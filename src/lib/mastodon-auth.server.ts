/**
 * Mastodon / Fediverse sign-in.
 *
 * There is no single Mastodon "cloud"
 * to register with: every instance is its own OAuth authorization server. So
 * ROUT registers itself dynamically on whichever instance the user names
 * (POST /api/v1/apps), runs the standard OAuth 2.0 authorization-code flow
 * against that host, verifies the account, and then mints a real ROUT session
 * on our own Neon database for the matching user.
 *
 * The instance-specific client secret never touches the browser: it travels
 * inside the encrypted `state` value and is only ever read back here.
 */
import { newCorrelationId, normalizeCorrelationId } from "./correlation";
import {
  MASTODON_SCOPES,
  fediverseEmail,
  fediverseHandle,
  normalizeInstance,
} from "./mastodon-instance";
import type { MastodonErrorCode } from "./mastodon-auth.errors";
import { secretCandidates } from "@/lib/dual-secret";

const APP_NAME = "ROUT";
const APP_WEBSITE = "https://rout.be";
const STATE_TTL_MS = 10 * 60 * 1000;
const FETCH_TIMEOUT_MS = 8000;

export class MastodonAuthError extends Error {
  readonly code: MastodonErrorCode;

  constructor(code: MastodonErrorCode, message: string) {
    super(message);
    this.name = "MastodonAuthError";
    this.code = code;
  }
}

/**
 * Structured, single-line server logging — greppable in Vercel / worker logs.
 * Only non-sensitive fields are ever recorded: no tokens, no keys, no state.
 */
/**
 * Correlation id of the sign-in attempt currently being handled. Set once at
 * the entry of each flow so every log line of that attempt shares one id and
 * can be followed end-to-end in the Vercel runtime logs.
 */
let currentCorrelationId: string | null = null;

export function setMastodonCorrelationId(cid: string | null): string {
  currentCorrelationId = cid ?? newCorrelationId();
  return currentCorrelationId;
}

export function mastodonLog(
  level: "info" | "warn" | "error",
  event: string,
  fields: Record<string, unknown> = {},
): void {
  const line = JSON.stringify({
    scope: "mastodon-auth",
    level,
    event,
    cid: currentCorrelationId,
    at: new Date().toISOString(),
    ...fields,
  });
  if (level === "error") console.error(line);
  else if (level === "warn") console.warn(line);
  else console.log(line);
}

type AppCredentials = { clientId: string; clientSecret: string };

/**
 * Best-effort cache so repeat sign-ins skip the registration round-trip.
 * Bounded LRU with a TTL: a flood of unique instances must not grow this
 * map (or pin stale credentials) without limit.
 */
const APP_CACHE_MAX = 256;
const APP_CACHE_TTL_MS = 7 * 24 * 3600 * 1000;
const appCache = new Map<string, { creds: AppCredentials; expiresAt: number }>();

function appCacheGet(key: string): AppCredentials | null {
  const hit = appCache.get(key);
  if (!hit) return null;
  if (hit.expiresAt <= Date.now()) {
    appCache.delete(key);
    return null;
  }
  // LRU touch: reinsert as most-recently-used.
  appCache.delete(key);
  appCache.set(key, hit);
  return hit.creds;
}

function appCacheSet(key: string, creds: AppCredentials): void {
  appCache.delete(key);
  appCache.set(key, { creds, expiresAt: Date.now() + APP_CACHE_TTL_MS });
  while (appCache.size > APP_CACHE_MAX) {
    const oldest = appCache.keys().next().value;
    if (oldest === undefined) break;
    appCache.delete(oldest);
  }
}

/**
 * Persistent registration cache (db/0144): one dynamic app registration per
 * instance + redirect URI, so repeat sign-ins never re-POST /api/v1/apps.
 * Falls back to the in-memory cache when the table is not there yet.
 */
async function readRegistrationCache(cacheKey: string): Promise<AppCredentials | null> {
  const [instance, redirectUri] = cacheKey.split("|");
  try {
    const { runSystemQuery } = await import("@/shared/platform/neon");
    const rows = (await runSystemQuery(
      "select * from public.rout_mastodon_app_get($1, $2)",
      [instance, redirectUri],
    )) as {
      client_id: string;
      client_secret: string;
    }[];
    const row = rows[0];
    return row ? { clientId: row.client_id, clientSecret: row.client_secret } : null;
  } catch {
    return null;
  }
}

async function writeRegistrationCache(cacheKey: string, creds: AppCredentials): Promise<void> {
  const [instance, redirectUri] = cacheKey.split("|");
  try {
    const { runSystemQuery } = await import("@/shared/platform/neon");
    await runSystemQuery("select public.rout_mastodon_app_put($1, $2, $3, $4)", [
      instance, redirectUri, creds.clientId, creds.clientSecret,
    ]);
  } catch {
    /* cache miss is fine: the in-memory map still covers this run */
  }
}

async function timedFetch(url: string, init?: RequestInit): Promise<Response> {
  // Central pinned egress guard: https:443, public DNS answers only,
  // socket pinned to the validated set (no rebinding), no redirects,
  // capped body — registration/token/verify responses included.
  try {
    const { pinnedOutboundFetch } = await import("./security/ssrf-guard.server");
    return await pinnedOutboundFetch(url, init ?? {}, {
      timeoutMs: FETCH_TIMEOUT_MS,
      maxBytes: 256 * 1024,
    });
  } catch {
    throw new MastodonAuthError(
      "instance_unreachable",
      "That instance could not be reached. Check the domain and try again.",
    );
  }
}

/* ------------------------------------------------------------------ state */

function stateSecrets(): string[] {
  // Dual-secret [CURRENT, PREVIOUS]: sealing uses CURRENT only,
  // opening tries both, so rotating MASTODON_STATE_SECRET does not
  // kill sign-ins already in flight. DATABASE_URL stays the legacy
  // single-secret fallback when no state secret is provisioned.
  const candidates = secretCandidates("MASTODON_STATE_SECRET");
  if (candidates.length > 0) return candidates;
  const fallback = process.env["DATABASE_URL"];
  if (!fallback) {
    throw new MastodonAuthError(
      "not_configured",
      "Mastodon sign-in is not configured: set MASTODON_STATE_SECRET in the deployment environment.",
    );
  }
  return [fallback];
}

async function stateKey(secret: string): Promise<CryptoKey> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(secret) as BufferSource,
  );
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

type StatePayload = {
  instance: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  next: string;
  exp: number;
  /** Correlation id of this sign-in attempt, so step 2 logs share step 1's id. */
  cid?: string;
  /** Random value mirrored only in this browser's HttpOnly state cookie. */
  browserBinding: string;
};

async function sealState(payload: StatePayload): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const data = new TextEncoder().encode(JSON.stringify(payload));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await stateKey(stateSecrets()[0]!), data as BufferSource),
  );
  const out = new Uint8Array(iv.length + sealed.length);
  out.set(iv);
  out.set(sealed, iv.length);
  return toBase64Url(out);
}

async function openState(state: string): Promise<StatePayload> {
  let payload: StatePayload;
  try {
    const raw = fromBase64Url(state);
    let plain: ArrayBuffer | null = null;
    for (const secret of stateSecrets()) {
      try {
        plain = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: raw.subarray(0, 12) as BufferSource },
          await stateKey(secret),
          raw.subarray(12) as BufferSource,
        );
        break;
      } catch {
        // Wrong candidate (or tampered state): try the next secret.
      }
    }
    if (!plain) throw new Error("state_decrypt_failed");
    payload = JSON.parse(new TextDecoder().decode(plain)) as StatePayload;
  } catch {
    throw new MastodonAuthError("state_invalid", "This sign-in request is not valid. Start again.");
  }
  if (!payload.exp || payload.exp < Date.now()) {
    throw new MastodonAuthError("state_expired", "This sign-in request expired. Start again.");
  }
  return payload;
}

/* --------------------------------------------------- dynamic registration */

/**
 * True when a registration for this instance already exists, so starting
 * sign-in needs no new POST /api/v1/apps (and no proof-of-work).
 */
export async function mastodonRegistrationCached(
  instance: string,
  origin: string,
): Promise<boolean> {
  const redirectUri = `${origin.replace(/\/$/, "")}/auth/mastodon/callback`;
  const cacheKey = `${instance}|${redirectUri}`;
  if (appCacheGet(cacheKey)) return true;
  const stored = await readRegistrationCache(cacheKey);
  if (stored) appCacheSet(cacheKey, stored);
  return stored !== null;
}

async function registerApp(
  instance: string,
  redirectUri: string,
  authorizeRegistration?: () => Promise<boolean>,
): Promise<AppCredentials> {
  const cacheKey = `${instance}|${redirectUri}`;
  const cached = appCacheGet(cacheKey) ?? (await readRegistrationCache(cacheKey));
  if (cached) {
    appCacheSet(cacheKey, cached);
    return cached;
  }

  // A NEW registration is an outbound write to a third-party instance
  // triggered by an unauthenticated visitor: it needs a memory-hard
  // proof-of-work (verified by the caller, burned single-use) plus
  // fail-closed per-instance and global caps, so neither IP rotation nor
  // instance rotation can turn ROUT into a registration-spam relay or
  // grow the registrations table without bound. Cache hits stay free.
  if (!authorizeRegistration || !(await authorizeRegistration())) {
    throw new MastodonAuthError(
      "registration_proof_required",
      "Confirm on the ROUT page before registering with a new instance.",
    );
  }
  const { hitRateLimit } = await import("@/shared/platform/rate-limit-db.server");
  const [perInstance, global] = await Promise.all([
    hitRateLimit("mastodon-register-instance", instance, { limit: 3, windowSec: 86_400 }, { failClosed: true }),
    hitRateLimit("mastodon-register-global", "all", { limit: 50, windowSec: 86_400 }, { failClosed: true }),
  ]);
  if (!perInstance.ok || !global.ok) {
    throw new MastodonAuthError(
      "registration_rate_limited",
      "Too many new instance registrations today. Try again later.",
    );
  }

  const body = new URLSearchParams({
    client_name: APP_NAME,
    redirect_uris: redirectUri,
    scopes: MASTODON_SCOPES,
    website: APP_WEBSITE,
  });
  const res = await timedFetch(`https://${instance}/api/v1/apps`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body,
  });
  if (!res.ok) {
    throw new MastodonAuthError(
      "instance_rejected",
      `${instance} refused the app registration (HTTP ${res.status}). It may not be a Mastodon-compatible server.`,
    );
  }
  const json = (await res.json().catch(() => null)) as {
    client_id?: string;
    client_secret?: string;
  } | null;
  if (!json?.client_id || !json.client_secret) {
    throw new MastodonAuthError(
      "instance_rejected",
      `${instance} returned an unexpected registration response.`,
    );
  }
  const creds = { clientId: json.client_id, clientSecret: json.client_secret };
  appCacheSet(cacheKey, creds);
  await writeRegistrationCache(cacheKey, creds);
  return creds;
}

/* ------------------------------------------------------------------ flow */

function safePath(next: string | undefined): string {
  if (!next || !next.startsWith("/") || next.startsWith("//")) return "/claim";
  return next;
}

/** Step 1: register (if needed) and build the instance authorize URL. */
export async function buildMastodonAuthorizeUrl(input: {
  instance: string;
  origin: string;
  next?: string;
  cid?: string;
  /**
   * Called only when this instance has no cached registration yet; must
   * verify (and burn) a proof-of-work for this request. Without it, a
   * first-time instance is refused instead of registered.
   */
  authorizeRegistration?: () => Promise<boolean>;
}): Promise<{ url: string; instance: string; cid: string; browserBinding: string }> {
  const cid = setMastodonCorrelationId(normalizeCorrelationId(input.cid));
  mastodonLog("info", "start_login", { instance: input.instance });
  const instance = normalizeInstance(input.instance);
  if (!instance) {
    throw new MastodonAuthError(
      "invalid_instance",
      "That does not look like a Fediverse domain — try mastodon.social or your own server.",
    );
  }
  const redirectUri = `${input.origin.replace(/\/$/, "")}/auth/mastodon/callback`;
  const { clientId, clientSecret } = await registerApp(instance, redirectUri, input.authorizeRegistration);
  const browserBinding = crypto.randomUUID();
  const state = await sealState({
    instance,
    clientId,
    clientSecret,
    redirectUri,
    next: safePath(input.next),
    exp: Date.now() + STATE_TTL_MS,
    cid,
    browserBinding,
  });
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: MASTODON_SCOPES,
    state,
  });
  mastodonLog("info", "authorize_url_built", { instance });
  return { url: `https://${instance}/oauth/authorize?${params.toString()}`, instance, cid, browserBinding };
}

type Account = { id: string; username: string; displayName: string; avatar: string | null; url: string };

async function verifyCredentials(instance: string, token: string): Promise<Account> {
  const { mastodonHandleUrl } = await import("./integrations/mastodon.server");
  mastodonHandleUrl(`@user@${instance}`);
  const res = await timedFetch(`https://${instance}/api/v1/accounts/verify_credentials`, {
    headers: { authorization: `Bearer ${token}`, accept: "application/json" },
  });
  if (!res.ok) {
    throw new MastodonAuthError(
      "account_unverified",
      `${instance} would not confirm your account (HTTP ${res.status}).`,
    );
  }
  const json = (await res.json().catch(() => null)) as {
    id?: string;
    username?: string;
    display_name?: string;
    avatar?: string;
    url?: string;
  } | null;
  if (!json?.username || typeof json.id !== "string" || !/^\d+$/.test(json.id))
    throw new MastodonAuthError("account_unverified", `${instance} returned an empty profile.`);
  return {
    id: json.id,
    username: json.username,
    displayName: json.display_name || json.username,
    avatar: json.avatar ?? null,
    url: json.url ?? `https://${instance}/@${json.username}`,
  };
}

async function exchangeCode(state: StatePayload, code: string): Promise<string> {
  const res = await timedFetch(`https://${state.instance}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: state.clientId,
      client_secret: state.clientSecret,
      redirect_uri: state.redirectUri,
      scope: MASTODON_SCOPES,
      code,
    }),
  });
  const json = (await res.json().catch(() => null)) as {
    access_token?: string;
    error_description?: string;
    error?: string;
  } | null;
  if (!res.ok || !json?.access_token) {
    mastodonLog("warn", "token_exchange_failed", {
      instance: state.instance,
      status: res.status,
      reason: json?.error ?? null,
    });
    throw new MastodonAuthError(
      "code_rejected",
      json?.error_description || json?.error || `${state.instance} rejected the authorization.`,
    );
  }
  return json.access_token;
}

/**
 * Maps the verified Fediverse account onto a ROUT account in Neon, creating it
 * on first sign-in. Returns the user id; the calling server function turns that
 * into the httpOnly session cookie, exactly like password sign-in does.
 */
async function mintNeonSession(instance: string, account: Account) {
  const { updateUserMetadata } = await import("./auth/users.server");
  const { mastodonSubject } = await import("./identity/link-rules");

  const subject = mastodonSubject(`https://${instance}`, String(account.id));
  const handle = fediverseHandle(account.username, instance);
  mastodonLog("info", "session_mint_started", { instance, handle });
  const metadata = {
    provider_kind: "mastodon",
    fediverse_handle: handle,
    fediverse_instance: instance,
    fediverse_url: account.url,
    full_name: account.displayName,
    avatar_url: account.avatar,
  };

  try {
    // 1. Al gekoppeld via een eerder bevestigd e-mailadres → meteen binnen.
    const { sql } = await import("@/shared/platform/neon");
    const linked = (await sql`
      select user_id from public.user_identities
       where provider = 'mastodon' and provider_account_id = ${subject}
       limit 1`) as Record<string, unknown>[];
    let userId = linked[0]?.["user_id"] ? String(linked[0]["user_id"]) : null;
    // Mutable handles and synthetic emails are never identity ownership proof.
    // 3. Nieuw: eerst een e-mailadres + code — nooit stil een account maken.
    if (!userId) {
      mastodonLog("info", "email_step_required", { instance, handle });
      return { userId: null, handle, subject, displayName: account.displayName };
    }
    await updateUserMetadata(userId, metadata);
    mastodonLog("info", "session_minted", { instance, handle });
    return { userId, handle, subject, displayName: account.displayName };
  } catch (error) {
    const reason = error instanceof Error ? error.message : "unknown";
    mastodonLog("error", "session_mint_failed", { instance, handle, reason });
    throw new MastodonAuthError("session_failed", "Could not start your session — try again.");
  }
}

/** Step 2: finish the flow for the callback route. */
export async function completeMastodonCallback(input: {
  code: string;
  state: string;
  browserBinding: string;
  cid?: string;
}) {
  const startedAt = Date.now();
  setMastodonCorrelationId(normalizeCorrelationId(input.cid));
  const state = await openState(input.state);
  const { mastodonBrowserBindingMatches } = await import("./mastodon-browser-binding");
  if (!mastodonBrowserBindingMatches(state.browserBinding, input.browserBinding)) {
    throw new MastodonAuthError("state_invalid", "This sign-in request belongs to a different browser. Start again.");
  }
  // The sealed state carries the id minted in step 1 — prefer it so both legs
  // of the OAuth round-trip appear under one correlation id.
  const cid = setMastodonCorrelationId(
    normalizeCorrelationId(state.cid) ?? normalizeCorrelationId(input.cid),
  );
  mastodonLog("info", "callback_started", { instance: state.instance });
  const token = await exchangeCode(state, input.code);
  const account = await verifyCredentials(state.instance, token);
  const session = await mintNeonSession(state.instance, account);
  mastodonLog("info", "callback_completed", {
    instance: state.instance,
    handle: session.handle,
    durationMs: Date.now() - startedAt,
  });
  return { ...session, instance: state.instance, next: safePath(state.next), cid };
}
