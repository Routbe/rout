/**
 * First-party memory-hard proof-of-work bot check (no Cloudflare, no
 * Google, no third-party package/script/service; the `altcha` npm package
 * was removed — the name survives only in the replay-store function and
 * the HMAC env var, which are database/operator contracts).
 *
 * Protocol v2 (`rout.pow.mh.v1`, engine: wasm/rout-pow):
 *   salt      = <128-bit nonce hex>?v=2&expires=<unix>&tier=<0|1|2>
 *               &act=<auth|form>&org=<host>&bkt=<egress bucket hash>
 *   challenge = sha256hex("rout.pow.mh.v1.seed|" + salt)   (the PoW seed)
 *   signature = HMAC-SHA256(key, "rout.pow.v2|" + salt + "|" + challenge)
 * The dedicated same-origin worker (/workers/rout-pow.js) fills a
 * tier-sized scratchpad from the seed and searches a nonce whose
 * data-dependent-read digest starts with the tier's zero bits; the server
 * verifies with the same WASM module (one fill + one trial). Every
 * binding (origin host, action class, egress network bucket, tier, TTL,
 * single-use nonce) lives in the signed salt, so none of it can be faked
 * or transplanted to another origin/action/network. Every accepted
 * signature is burned exactly once in the database
 * (`rout_altcha_verify_and_burn`, db/54): a proof can never be replayed.
 * Difficulty adapts: identity failures and egress velocity raise the tier
 * (see altcha.functions.ts); a normal sign-in stays at tier 0.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { sql, withDbContext } from "@/shared/platform/neon";
import { POW_TIERS, isPowTierIndex, powVerifyBits } from "@/lib/pow-wasm/host";
import { trustedClientIp } from "@/shared/platform/client-ip";
import { secretCandidates } from "@/lib/dual-secret";

const TTL_SECONDS = 300;
/** Same salt as the server-side sign-in throttle key (src/lib/signin-guard.server.ts). */
const THROTTLE_SALT = "rout:signin-guard:v1";
const HARD_AFTER_FAILURES = 3;

export type PowAction = "auth" | "form";
export const isPowAction = (v: unknown): v is PowAction => v === "auth" || v === "form";

export interface PowBinding {
  /** Exact host the challenge was issued for (origin binding). */
  host: string;
  action: PowAction;
  /** Hashed egress network bucket (see egressBucketHash). */
  bucketHash: string;
}

export interface AltchaChallenge {
  v: 2;
  algorithm: "ROUT-MH-SHA256";
  /** PoW seed, hex. */
  challenge: string;
  salt: string;
  signature: string;
  tier: 0 | 1 | 2;
  expires: number;
}

export type AltchaResult = { ok: true } | { ok: false; reason: string };

let warnedDerived = false;

/**
 * ALTCHA_HMAC_KEY, or a key derived from another server-only secret (auth secret, then the
 * database URL). Never a value from the source tree: with no secret at all the bot check is
 * not configured and fails closed, because a public constant would let anyone forge proofs.
 */
async function hmacKey(): Promise<string | null> {
  const keys = await hmacKeys();
  return keys[0] ?? null;
}

/**
 * Dual-secret candidates [CURRENT, PREVIOUS] for ALTCHA_HMAC_KEY:
 * issuance signs with CURRENT only; verification accepts either, so
 * rotating the key does not burn proofs already being solved.
 * The derived fallback (no direct key) is a single candidate.
 */
async function hmacKeys(): Promise<string[]> {
  const direct = secretCandidates("ALTCHA_HMAC_KEY").filter((k) => k.length >= 16);
  if (direct.length > 0) return direct;
  const { resolveAuthSecret } = await import("@/lib/better-auth.server");
  const dbUrl = process.env["DATABASE_URL"];
  const seed = resolveAuthSecret()?.secret ?? (dbUrl && dbUrl.length >= 16 ? dbUrl : null);
  if (!seed) {
    console.error("[pow] No ALTCHA_HMAC_KEY, BETTER_AUTH_SECRET or DATABASE_URL set: bot check refuses all proofs.");
    return [];
  }
  if (!warnedDerived) {
    warnedDerived = true;
    console.warn("[pow] ALTCHA_HMAC_KEY not set — using a key derived from the auth secret.");
  }
  return [createHash("sha256").update(`rout-altcha:${seed}`).digest("hex")];
}

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
const seedForSalt = (salt: string) => sha256(`rout.pow.mh.v1.seed|${salt}`);

/**
 * Egress network bucket for a request: IPv4 /24, IPv6 /48, or "unknown"
 * when no trusted edge header carries an address (client-ip.ts rule).
 * Coarse enough to survive address churn inside one egress network,
 * narrow enough that a proof solved elsewhere cannot be spent here.
 */
export function egressBucket(request: Request): string {
  const ip = trustedClientIp(request.headers);
  if (!ip) return "unknown";
  if (ip.includes(":")) {
    const groups = ip.split(":");
    return `${groups.slice(0, 3).join(":")}::/48`;
  }
  const octets = ip.split(".");
  return `${octets.slice(0, 3).join(".")}.0/24`;
}

/** Keyed, truncated bucket hash for the signed salt (no raw network in proofs). */
export async function egressBucketHash(request: Request): Promise<string> {
  const key = await hmacKey();
  const bucket = egressBucket(request);
  if (!key) return sha256(`rout.pow.bucket|${bucket}`).slice(0, 16);
  return createHmac("sha256", key).update(`rout.pow.bucket|${bucket}`).digest("hex").slice(0, 16);
}

/** Bucket hashes under every dual-secret candidate (verify side). */
async function egressBucketHashes(request: Request): Promise<string[]> {
  const keys = await hmacKeys();
  const bucket = egressBucket(request);
  if (keys.length === 0) return [sha256(`rout.pow.bucket|${bucket}`).slice(0, 16)];
  return keys.map((key) =>
    createHmac("sha256", key).update(`rout.pow.bucket|${bucket}`).digest("hex").slice(0, 16),
  );
}

/** Binding for the current request + action class. */
export async function powBindingFor(request: Request, action: PowAction): Promise<PowBinding> {
  return {
    host: new URL(request.url).host.toLowerCase(),
    action,
    bucketHash: await egressBucketHash(request),
  };
}

export async function createAltchaChallenge(
  opts: { hard?: boolean; tier?: 0 | 1 | 2; binding?: PowBinding } = {},
): Promise<AltchaChallenge> {
  // Lazy cleanup instead of an hourly cron: ~5% of challenges purge expired replay rows, non-blocking.
  if (Math.random() < 0.05) void purgeExpiredAltcha().catch(() => undefined);
  const tier = opts.tier ?? (opts.hard ? 2 : 0);
  const expires = Math.floor(Date.now() / 1000) + TTL_SECONDS;
  const binding = opts.binding ?? { host: "", action: "form" as PowAction, bucketHash: "" };
  const params = new URLSearchParams({
    v: "2",
    expires: String(expires),
    tier: String(tier),
    act: binding.action,
    org: binding.host,
    bkt: binding.bucketHash,
  });
  const salt = `${randomBytes(16).toString("hex")}?${params.toString()}`;
  const challenge = seedForSalt(salt);
  const key = await hmacKey();
  if (!key) throw new Error("altcha_not_configured");
  const signature = createHmac("sha256", key)
    .update(`rout.pow.v2|${salt}|${challenge}`)
    .digest("hex");
  return { v: 2, algorithm: "ROUT-MH-SHA256", challenge, salt, signature, tier, expires };
}

function safeEqual(a: string, b: string) {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

export interface VerifyAltchaOptions {
  requireHard?: boolean;
  /** Minimum acceptable tier (adaptive difficulty floor). */
  minTier?: 0 | 1 | 2;
  /** Expected binding; every provided field must match the signed salt. */
  binding?: Partial<PowBinding>;
  /** Derive the expected binding from this request (action defaults to form). */
  request?: Request;
  action?: PowAction;
}

/** Checks a proof (base64 JSON). Consumes it on success, so it works exactly once. */
export async function verifyAltcha(
  payload: string | null | undefined,
  opts: VerifyAltchaOptions = {},
): Promise<AltchaResult> {
  if (!payload) return { ok: false, reason: "missing" };
  // No server secret: refuse everything, whatever the payload claims.
  const keys = await hmacKeys();
  if (keys.length === 0) return { ok: false, reason: "not_configured" };
  let p: {
    v?: unknown;
    algorithm?: unknown;
    challenge?: unknown;
    nonce?: unknown;
    salt?: unknown;
    signature?: unknown;
  };
  try {
    p = JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
  } catch {
    return { ok: false, reason: "malformed" };
  }
  const { algorithm, challenge, nonce, salt, signature } = p;
  if (
    p.v !== 2 ||
    algorithm !== "ROUT-MH-SHA256" ||
    typeof challenge !== "string" ||
    !/^[0-9a-f]{64}$/.test(challenge) ||
    typeof salt !== "string" ||
    salt.length > 512 ||
    typeof signature !== "string" ||
    !/^[0-9a-f]{64}$/.test(signature) ||
    typeof nonce !== "string" ||
    !/^\d{1,19}$/.test(nonce)
  ) {
    return { ok: false, reason: "malformed" };
  }

  const params = new URLSearchParams(salt.split("?")[1] ?? "");
  if (params.get("v") !== "2") return { ok: false, reason: "malformed" };
  const expires = Number(params.get("expires"));
  if (!expires || expires * 1000 < Date.now()) return { ok: false, reason: "expired" };
  const tierRaw = Number(params.get("tier"));
  if (!isPowTierIndex(tierRaw)) return { ok: false, reason: "malformed" };
  const tier = tierRaw;
  if ((opts.requireHard && tier < 2) || (opts.minTier !== undefined && tier < opts.minTier)) {
    return { ok: false, reason: "too_easy" };
  }

  // Binding: origin host + action + egress bucket must match the request
  // the proof is spent on. A challenge issued for another host, another
  // action class or another egress network is worthless here.
  const expected: Partial<PowBinding> = {
    ...(opts.request ? await powBindingFor(opts.request, opts.action ?? "form") : {}),
    ...opts.binding,
  };
  if (expected.host !== undefined && params.get("org") !== expected.host) {
    return { ok: false, reason: "binding_mismatch" };
  }
  if (expected.action !== undefined && params.get("act") !== expected.action) {
    return { ok: false, reason: "binding_mismatch" };
  }
  if (expected.bucketHash !== undefined && params.get("bkt") !== expected.bucketHash) {
    // Dual-secret overlap: a proof issued before rotation carries the
    // bucket hash under PREVIOUS. Accept any candidate's hash for
    // this same egress bucket; another network still mismatches all.
    const accepted = opts.request ? await egressBucketHashes(opts.request) : [];
    if (!params.get("bkt") || !accepted.includes(params.get("bkt")!)) {
      return { ok: false, reason: "binding_mismatch" };
    }
  }

  if (!safeEqual(seedForSalt(salt), challenge)) return { ok: false, reason: "bad_solution" };
  let signatureOk = false;
  for (const key of keys) {
    const expectedSig = createHmac("sha256", key)
      .update(`rout.pow.v2|${salt}|${challenge}`)
      .digest("hex");
    if (safeEqual(expectedSig, signature)) signatureOk = true;
  }
  if (!signatureOk) return { ok: false, reason: "bad_signature" };

  // Memory-hard work check with the same WASM engine the worker solved in.
  let bits: number;
  try {
    const seed = Uint8Array.from(Buffer.from(challenge, "hex"));
    bits = await powVerifyBits(seed, POW_TIERS[tier]!, BigInt(nonce));
  } catch (err) {
    console.error("[pow] verifier unavailable:", err instanceof Error ? err.message : err);
    return { ok: false, reason: "store_unavailable" };
  }
  if (bits < POW_TIERS[tier]!.bits) return { ok: false, reason: "bad_solution" };

  try {
    // 0232: the database burns the signature exactly once (and checks expiry on
    // its own clock); the app role has no direct access to the replay store.
    // 0321: the definer is system-or-admin guarded, so the call runs in an
    // explicitly empty (system) context — a signed-in session spending a
    // proof must not turn into a 42501.
    const burn = async () =>
      String(
        (
          (await withDbContext({ userId: null, workspaceId: null }, () =>
            sql`select public.rout_altcha_verify_and_burn(${signature}, to_timestamp(${expires})) as r`,
          )) as { r: string }[]
        )[0]?.r,
      );
    let outcome: string;
    try {
      outcome = await burn();
    } catch {
      // One immediate retry: a transient gateway/network blip must never turn
      // a valid, freshly solved proof into a failed sign-in.
      outcome = await burn();
    }
    if (outcome === "replayed") return { ok: false, reason: "replayed" };
    if (outcome === "expired") return { ok: false, reason: "expired" };
    if (outcome !== "ok") return { ok: false, reason: "malformed" };
  } catch (err) {
    console.error("[pow] replay store unavailable:", err instanceof Error ? err.message : err);
    return { ok: false, reason: "store_unavailable" };
  }
  return { ok: true };
}

/** Throws a readable error when the proof is missing or invalid (server functions). */
export async function assertHuman(
  payload: string | null | undefined,
  action: PowAction = "form",
) {
  let request: Request | undefined;
  try {
    const { getRequest } = await import("@tanstack/react-start/server");
    request = getRequest();
  } catch {
    request = undefined;
  }
  const result = await verifyAltcha(payload, { request, action });
  if (!result.ok) throw new Error("Botcontrole mislukt. Herlaad de pagina en probeer opnieuw.");
}

export function throttleHashForEmail(email: string): string {
  return sha256(`${THROTTLE_SALT}|${email.trim().toLowerCase()}`);
}

/** Recent failed attempts for this identity (existing signin_throttle). */
export async function identityFailureCount(
  identityHash: string | null | undefined,
): Promise<number> {
  if (!identityHash) return 0;
  try {
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () =>
      sql`select public.rout_signin_throttle_failures(${identityHash}) as failures`,
    )) as Array<{ failures?: number }>;
    return Number(rows[0]?.failures ?? 0);
  } catch {
    return 0;
  }
}

/** True after ≥3 recent failed attempts for this identity. */
export async function identityNeedsHardChallenge(
  identityHash: string | null | undefined,
): Promise<boolean> {
  return (await identityFailureCount(identityHash)) >= HARD_AFTER_FAILURES;
}

/** Deletes expired replay rows (cron). */
export async function purgeExpiredAltcha(): Promise<{ deleted: number }> {
  const rows = (await withDbContext({ userId: null, workspaceId: null }, () =>
    sql`select public.rout_altcha_purge() as n`,
  )) as { n: number }[];
  return { deleted: Number(rows[0]?.n ?? 0) };
}
