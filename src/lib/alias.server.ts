/**
 * Server-only alias helpers: registers `username@rout.be` aliases that
 * forward to the member's real inbox.
 *
 * Provider selection (Phase 6A ImprovMX exit; code default removed):
 *   - MAIL_ALIAS_PROVIDER="improvmx": the legacy ImprovMX API path,
 *     reachable only by this explicit opt-in. A present
 *     IMPROVMX_API_KEY on its own selects nothing.
 *   - MAIL_ALIAS_PROVIDER="stalwart": the own 6A engine. Operations go to
 *     the internal Stalwart sidecar (MAIL_6A_ALIAS_ENDPOINT, bearer token
 *     MAIL_6A_ALIAS_TOKEN) which applies them to the Stalwart directory
 *     under the alias-engine state machine (src/lib/mail/alias-engine.ts).
 *     The endpoint must be HTTPS or loopback/private HTTP; the ack must
 *     echo the alias, anything else fails closed. No ImprovMX fallback.
 *   - Unset/empty ("disabled") or any other value ("invalid"):
 *     not_configured, no provider call, never a silent provider guess.
 *     Selection itself lives in src/lib/mail/alias-provider.ts and is
 *     shared with email-aliases.server.ts so the paths cannot drift.
 * Without explicit configuration every call degrades to `not_configured`.
 */
import { sql } from "@/lib/neon";
import { isReservedSlug } from "./reserved-slugs";
import { resolveAliasProvider, type AliasProvider } from "./mail/alias-provider";

export type { AliasProvider };

const IMPROVMX_DOMAIN = "rout.be";
const API_BASE = `https://api.improvmx.com/v3/domains/${IMPROVMX_DOMAIN}/aliases`;

type Row = Record<string, unknown>;

export type AliasFailure =
  | "not_configured"
  | "no_username"
  | "no_forward"
  /** Forwarding address awaiting double opt-in confirmation. */
  | "unconfirmed_forward"
  | "api_error"
  | "not_found"
  /** System mail name (hallo, info, …): never provisionable by a member. */
  | "reserved_alias"
  /** Provider already holds this alias for someone else: manual review. */
  | "alias_conflict"
  /** Free/unverified account: aliases are reserved for paid or verified members. */
  | "not_entitled";

export type AliasResult =
  | { ok: true; alias: string; forward: string }
  | { ok: false; reason: AliasFailure; detail?: string };

/** Maps an alias attempt onto the status column, without relying on narrowing. */
function aliasStatusFor(result: AliasResult): string {
  if (result.ok) return "active";
  const reason = "reason" in result ? result.reason : null;
  return reason === "not_configured" ? "pending" : "failed";
}

export function improvmxKey(): string | null {
  return process.env["IMPROVMX_API_KEY"] ?? null;
}

export function aliasProvider(): AliasProvider {
  return resolveAliasProvider();
}

/** True when the selected alias provider is usable. */
export function aliasConfigured(): boolean {
  const provider = aliasProvider();
  if (provider === "improvmx") return improvmxKey() !== null;
  if (provider === "stalwart") return stalwartAliasConfig() !== null;
  return false;
}

function stalwartAliasConfig(): { endpoint: string; token: string } | null {
  const endpoint = process.env["MAIL_6A_ALIAS_ENDPOINT"]?.trim();
  const token = process.env["MAIL_6A_ALIAS_TOKEN"];
  if (!endpoint || !token) return null;
  let url: URL;
  try { url = new URL(endpoint); } catch { return null; }
  const privateHttp = url.protocol === "http:" &&
    /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(url.hostname);
  if (url.protocol !== "https:" && !privateHttp) return null;
  return { endpoint: url.toString().replace(/\/$/, ""), token };
}

/**
 * One alias operation against the 6A sidecar. Idempotency key binds the
 * operation to alias+forward so queue retries cannot double-apply.
 */
async function stalwartAliasOp(
  action: "create" | "delete" | "pause",
  alias: string,
  forward: string,
): Promise<AliasResult> {
  const cfg = stalwartAliasConfig();
  if (!cfg) return { ok: false, reason: "not_configured" };
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(`${action}:${alias}:${forward}`),
  );
  const idempotencyKey = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  let res: Response;
  try {
    res = await fetch(`${cfg.endpoint}/aliases`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${cfg.token}`,
        "Idempotency-Key": idempotencyKey,
      },
      body: JSON.stringify({ action, alias, domain: IMPROVMX_DOMAIN, forward }),
      signal: AbortSignal.timeout(5000),
    });
  } catch (error) {
    return { ok: false, reason: "api_error", detail: error instanceof Error ? error.message : "unreachable" };
  }
  if (res.status === 409) return { ok: false, reason: "alias_conflict" };
  if (res.status === 404 && action === "delete") return { ok: false, reason: "not_found" };
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    return { ok: false, reason: "api_error", detail: detail.slice(0, 300) };
  }
  const ack = (await res.json().catch(() => null)) as { ok?: boolean; alias?: string } | null;
  if (ack?.ok !== true || ack.alias !== `${alias}@${IMPROVMX_DOMAIN}`) {
    return { ok: false, reason: "api_error", detail: "6A sidecar ack mismatch" };
  }
  return { ok: true, alias: ack.alias, forward };
}

function authHeaders(key: string) {
  return {
    Authorization: `Basic ${btoa(`api:${key}`)}`,
    "Content-Type": "application/json",
  };
}

/**
 * Creates the alias on ImprovMX. On 409 the existing alias is NEVER blindly
 * overwritten (audit H3): a PUT happens only when ownership is provable —
 * an ACTIVE email_aliases row for this same user/handle/domain (a
 * pending/failed row can be self-created by a conflicting save, G1) — or when the
 * existing alias already forwards to exactly this destination. Anything
 * else fails closed as alias_conflict for manual review, so a claimed
 * system name can never hijack an existing mailbox.
 */
export async function createAlias(
  username: string,
  forward: string,
  ownerUserId?: string,
): Promise<AliasResult> {
  const alias = username.trim().toLowerCase().replace(/^@/, "");
  if (!alias) return { ok: false, reason: "no_username" };
  if (isReservedSlug(alias)) return { ok: false, reason: "reserved_alias" };
  if (!forward.includes("@")) return { ok: false, reason: "no_forward" };
  const provider = aliasProvider();
  if (provider === "stalwart") return stalwartAliasOp("create", alias, forward);
  if (provider !== "improvmx") return { ok: false, reason: "not_configured" };

  const key = improvmxKey();
  if (!key) return { ok: false, reason: "not_configured" };
  let res = await fetch(API_BASE, {
    method: "POST",
    headers: authHeaders(key),
    body: JSON.stringify({ alias, forward }),
  });

  if (res.status === 409) {
    const existing = await fetch(`${API_BASE}/${encodeURIComponent(alias)}`, {
      headers: authHeaders(key),
    }).catch(() => null);
    const existingForward = existing?.ok
      ? ((await existing.json().catch(() => null)) as { alias?: { forward?: string } } | null)
          ?.alias?.forward
      : undefined;
    if (existingForward && existingForward.toLowerCase() === forward.toLowerCase()) {
      return { ok: true, alias: `${alias}@${IMPROVMX_DOMAIN}`, forward };
    }
    let owned = false;
    if (ownerUserId) {
      const rows = (await sql`
        select 1 from public.email_aliases
         where user_id = ${ownerUserId} and handle = ${alias} and domain = ${IMPROVMX_DOMAIN}
           and status = 'active'
         limit 1
      `) as Row[];
      owned = rows.length > 0;
    }
    if (!owned) {
      console.error("[alias:conflict-manual-review]", alias);
      return { ok: false, reason: "alias_conflict" };
    }
    res = await fetch(`${API_BASE}/${encodeURIComponent(alias)}`, {
      method: "PUT",
      headers: authHeaders(key),
      body: JSON.stringify({ forward }),
    });
  }

  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    return { ok: false, reason: "api_error", detail: detail.slice(0, 300) };
  }
  return { ok: true, alias: `${alias}@${IMPROVMX_DOMAIN}`, forward };
}

/** Deletes an alias entirely — used when a user is permanently banned. */
export async function deleteAlias(username: string): Promise<AliasResult> {
  const alias = username.trim().toLowerCase().replace(/^@/, "");
  if (!alias) return { ok: false, reason: "no_username" };
  const provider = aliasProvider();
  if (provider === "stalwart") return stalwartAliasOp("delete", alias, "");
  if (provider !== "improvmx") return { ok: false, reason: "not_configured" };
  const key = improvmxKey();
  if (!key) return { ok: false, reason: "not_configured" };

  const res = await fetch(`${API_BASE}/${encodeURIComponent(alias)}`, {
    method: "DELETE",
    headers: authHeaders(key),
  });
  if (res.status === 404) return { ok: false, reason: "not_found" };
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    return { ok: false, reason: "api_error", detail: detail.slice(0, 300) };
  }
  return { ok: true, alias: `${alias}@${IMPROVMX_DOMAIN}`, forward: "" };
}

/**
 * Emergency pause: repoints the alias at a black-hole address so incoming mail
 * stops reaching the member without losing the reservation.
 */
export const ALIAS_BLACKHOLE = `paused@${IMPROVMX_DOMAIN}`;

export async function pauseAlias(username: string): Promise<AliasResult> {
  const alias = username.trim().toLowerCase().replace(/^@/, "");
  if (!alias) return { ok: false, reason: "no_username" };
  // Never black-hole a system mailbox through the member alias path.
  if (isReservedSlug(alias)) return { ok: false, reason: "reserved_alias" };
  const provider = aliasProvider();
  if (provider === "stalwart") return stalwartAliasOp("pause", alias, ALIAS_BLACKHOLE);
  if (provider !== "improvmx") return { ok: false, reason: "not_configured" };
  const key = improvmxKey();
  if (!key) return { ok: false, reason: "not_configured" };

  const res = await fetch(`${API_BASE}/${encodeURIComponent(alias)}`, {
    method: "PUT",
    headers: authHeaders(key),
    body: JSON.stringify({ forward: ALIAS_BLACKHOLE }),
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    return { ok: false, reason: "api_error", detail: detail.slice(0, 300) };
  }
  return { ok: true, alias: `${alias}@${IMPROVMX_DOMAIN}`, forward: ALIAS_BLACKHOLE };
}

/**
 * Looks the profile up and provisions its alias. Used by the payment webhook.
 *
 * Hard gate: only an active member who is paid or verified may hold a
 * @rout.be alias. Free/unverified accounts never get one provisioned.
 */
export async function provisionAliasForUser(userId: string): Promise<AliasResult> {
  const rows = (await sql`
    select username, forwarding_email_verified, is_paid, verified, status,
           is_banned, is_suspended
      from public.profiles
     where id = ${userId}
     limit 1
  `) as Row[];
  const { readMyPrivateProfile } = await import("@/lib/profile-private.server");
  const profile = rows[0] ? { ...rows[0], forwarding_email: (await readMyPrivateProfile(userId))?.forwarding_email ?? null } : undefined;

  if (!profile?.["username"]) return { ok: false, reason: "no_username" };

  const entitled =
    (profile["is_paid"] === true || profile["verified"] === true) &&
    profile["status"] === "active" &&
    profile["is_banned"] !== true &&
    profile["is_suspended"] !== true;

  if (!entitled) {
    await sql`update public.profiles set alias_status = 'none' where id = ${userId}`;
    return { ok: false, reason: "not_entitled" };
  }

  let forward = (profile["forwarding_email"] as string | null) ?? null;
  if (forward && profile["forwarding_email_verified"] !== true) {
    // Double opt-in: never forward to an address the owner has not confirmed.
    await sql`update public.profiles set alias_status = 'pending' where id = ${userId}`;
    return { ok: false, reason: "unconfirmed_forward" };
  }
  if (!forward) {
    // Fallback to the account address only when that address is confirmed
    // (audit L5): an unconfirmed typed address must never receive mail.
    const userRows =
      (await sql`select email, email_confirmed_at from public.users where id = ${userId} limit 1`) as Row[];
    forward = userRows[0]?.["email_confirmed_at"]
      ? ((userRows[0]?.["email"] as string | null) ?? null)
      : null;
    if (!forward) {
      await sql`update public.profiles set alias_status = 'pending' where id = ${userId}`;
      return { ok: false, reason: "unconfirmed_forward" };
    }
  }
  if (!forward) return { ok: false, reason: "no_forward" };

  const result = await createAlias(profile["username"] as string, forward, userId);

  await sql`
    update public.profiles
       set forwarding_email = ${forward}, alias_status = ${aliasStatusFor(result)}
     where id = ${userId}
  `;

  return result;
}

/** Moves an alias to a new handle: create the new one, drop the old one. */
export async function renameAliasForUser(
  userId: string,
  previousUsername: string | null,
): Promise<AliasResult> {
  const result = await provisionAliasForUser(userId);
  if (result.ok && previousUsername && previousUsername !== result.alias.split("@")[0]) {
    await deleteAlias(previousUsername).catch(() => undefined);
  }
  return result;
}

/** Freezes (bans) the alias: delete on ImprovMX + mark the profile. */
export async function freezeAliasForUser(userId: string): Promise<AliasResult> {
  const rows = (await sql`
    select username from public.profiles where id = ${userId} limit 1
  `) as Row[];
  const profile = rows[0];
  if (!profile?.["username"]) return { ok: false, reason: "no_username" };

  const result = await deleteAlias(profile["username"] as string);
  await sql`update public.profiles set alias_status = 'frozen' where id = ${userId}`;
  return result;
}

export type AliasHealth = {
  configured: boolean;
  domain: string;
  remoteCount: number | null;
  error?: string;
};

/**
 * Reports whether the selected alias provider is reachable. ImprovMX is
 * probed only when explicitly selected; disabled/invalid never call it.
 */
export async function aliasHealth(): Promise<AliasHealth> {
  const provider = aliasProvider();
  if (provider === "stalwart") {
    return { configured: aliasConfigured(), domain: IMPROVMX_DOMAIN, remoteCount: null };
  }
  if (provider !== "improvmx") {
    return {
      configured: false,
      domain: IMPROVMX_DOMAIN,
      remoteCount: null,
      error: provider === "disabled" ? "alias provider disabled" : "alias provider invalid",
    };
  }
  const key = improvmxKey();
  if (!key) return { configured: false, domain: IMPROVMX_DOMAIN, remoteCount: null };
  try {
    const res = await fetch(`${API_BASE}?limit=1`, { headers: authHeaders(key) });
    if (!res.ok) {
      return {
        configured: true,
        domain: IMPROVMX_DOMAIN,
        remoteCount: null,
        error: `ImprovMX responded ${res.status}`,
      };
    }
    const body = (await res.json()) as { total?: number; aliases?: unknown[] };
    return {
      configured: true,
      domain: IMPROVMX_DOMAIN,
      remoteCount: body.total ?? body.aliases?.length ?? null,
    };
  } catch (error) {
    return {
      configured: true,
      domain: IMPROVMX_DOMAIN,
      remoteCount: null,
      error: error instanceof Error ? error.message : "Unreachable",
    };
  }
}
