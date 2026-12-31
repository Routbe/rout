/**
 * Client ID Metadata Documents (CIMD) — the primary client identification
 * for MCP/agent clients (blueprint §3.2). The client_id is an https URL;
 * ROUT fetches the JSON document, validates it against class-1 policy and
 * registers/refreshes the client row (db/0319). DCR is only the fallback.
 *
 * SSRF defence is the design, not a detail: https only, no credentials,
 * every DNS answer checked for private/loopback/link-local space before
 * every hop (validateOutboundUrlWithAddresses; either family failing to
 * resolve fails closed), and the connection is pinned to that validated
 * address set — the hostname is never resolved a second time, so DNS
 * rebinding between check and connect cannot steer the socket inward,
 * while TLS SNI, certificate hostname and the Host header still name
 * the original host. At most 2 redirects, each revalidated and
 * re-pinned, 5 s per hop, a hard 64 KiB streaming cap that aborts the
 * request while reading (never buffering an unbounded body first),
 * JSON content-type required, no credentials sent, positive cache 1 h
 * and negative cache 5 min against fetch amplification, plus a
 * per-host fetch rate limit.
 */
import { isCimdClientId, parseCimdDocument, type DynamicClient } from "./agent-lane";
import { pinnedLookupFor, readCappedBody } from "@/lib/security/ssrf-guard.server";

// The pinning primitives live in the central egress guard now; re-exported
// here because this module's tests and docs name them as the CIMD boundary.
export { pinnedLookupFor, readCappedBody };

const MAX_DOC_BYTES = 64 * 1024;
const POSITIVE_TTL_S = 3600;
const NEGATIVE_TTL_S = 300;

async function cacheGet(
  url: string,
): Promise<{ doc: unknown; negative: boolean; fresh: boolean } | null> {
  const { sql, withDbContext } = await import("@/shared/platform/neon");
  const rows = (await withDbContext(
    { userId: null, workspaceId: null },
    () => sql`select doc, negative, fresh from public.rout_oauth_cimd_cache_get(${url})`,
  )) as Array<{ doc: unknown; negative: boolean; fresh: boolean }>;
  return rows[0] ?? null;
}

async function cachePut(url: string, doc: unknown, negative: boolean): Promise<void> {
  const { sql, withDbContext } = await import("@/shared/platform/neon");
  await withDbContext(
    { userId: null, workspaceId: null },
    () =>
      sql`select public.rout_oauth_cimd_cache_put(${url}, ${doc === null ? null : JSON.stringify(doc)}::jsonb,
      ${negative}, ${negative ? NEGATIVE_TTL_S : POSITIVE_TTL_S})`,
  ).catch(() => undefined);
}

/** Fetch one metadata document with the full SSRF boundary. Null = refused. */
export async function fetchCimdDocument(clientIdUrl: string): Promise<unknown | null> {
  const { pinnedOutboundFetch } = await import("@/lib/security/ssrf-guard.server");
  let res: Response;
  try {
    // Central pinned egress guard: https:443, every DNS answer public,
    // socket pinned to the validated set, at most 2 redirects each
    // revalidated + re-pinned, 5 s per hop, 64 KiB streaming cap.
    res = await pinnedOutboundFetch(
      clientIdUrl,
      { headers: { accept: "application/json" } },
      { timeoutMs: 5000, maxBytes: MAX_DOC_BYTES, maxRedirects: 2 },
    );
  } catch {
    return null;
  }
  if (!res.ok) return null;
  const type = res.headers.get("content-type") ?? "";
  if (!/(^|\/)json\b/.test(type)) return null;
  const text = await res.text().catch(() => "");
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/**
 * Resolve a CIMD client_id to a registered client, fetching and caching
 * the metadata document when needed. Returns null when the document is
 * unreachable, invalid or rate-limited; the authorize flow then answers
 * invalid_client without ever redirecting to an unvalidated URI.
 */
export async function resolveCimdClient(clientId: string): Promise<DynamicClient | null> {
  if (!isCimdClientId(clientId)) return null;
  const cached = await cacheGet(clientId).catch(() => null);
  if (cached?.fresh) {
    if (cached.negative) return null;
    const parsed = parseCimdDocument(cached.doc, clientId);
    return parsed.ok ? parsed.client : null;
  }
  // Fetch-amplification brake: at most a few cold fetches per host.
  const { hitRateLimit } = await import("@/shared/platform/rate-limit-db.server");
  const host = new URL(clientId).hostname;
  const rl = await hitRateLimit(
    "cimd-fetch",
    host,
    { limit: 10, windowSec: 3600 },
    { failClosed: true },
  ).catch(() => ({ ok: false, retryAfter: 60 }));
  if (!rl.ok) return null;

  const doc = await fetchCimdDocument(clientId);
  const parsed = doc === null ? null : parseCimdDocument(doc, clientId);
  if (!parsed?.ok) {
    await cachePut(clientId, null, true);
    return null;
  }
  await cachePut(clientId, doc, false);
  return parsed.client;
}

/** Persist a validated dynamic client (CIMD refresh or DCR registration). */
export async function registerDynamicClient(
  kind: "cimd" | "dcr",
  client: DynamicClient,
): Promise<boolean> {
  const { sql, withDbContext } = await import("@/shared/platform/neon");
  const rows = (await withDbContext(
    { userId: null, workspaceId: null },
    () =>
      sql`select public.rout_oauth_client_register_dynamic_v2(${kind}, ${client.clientId}, ${client.name},
      ${client.logoUrl}, ${client.homepageUrl}, ${client.redirectUris}, ${client.scopes},
      ${kind === "cimd" ? client.clientId : null}, ${client.tokenEndpointAuthMethod},
      ${client.jwks ? JSON.stringify(client.jwks) : null}::jsonb) as ok`,
  )) as Array<{ ok: boolean }>;
  return rows[0]?.ok === true;
}
