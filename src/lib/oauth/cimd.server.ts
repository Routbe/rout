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
import https from "node:https";
import type { IncomingMessage } from "node:http";
import type { LookupFunction } from "node:net";
import { isCimdClientId, parseCimdDocument, type DynamicClient } from "./agent-lane";
import type { ResolvedAddress } from "@/lib/safe-fetch.server";

const MAX_DOC_BYTES = 64 * 1024;
const POSITIVE_TTL_S = 3600;
const NEGATIVE_TTL_S = 300;

async function cacheGet(
  url: string,
): Promise<{ doc: unknown; negative: boolean; fresh: boolean } | null> {
  const { sql, withDbContext } = await import("@/lib/neon");
  const rows = (await withDbContext(
    { userId: null, workspaceId: null },
    () => sql`select doc, negative, fresh from public.rout_oauth_cimd_cache_get(${url})`,
  )) as Array<{ doc: unknown; negative: boolean; fresh: boolean }>;
  return rows[0] ?? null;
}

async function cachePut(url: string, doc: unknown, negative: boolean): Promise<void> {
  const { sql, withDbContext } = await import("@/lib/neon");
  await withDbContext(
    { userId: null, workspaceId: null },
    () =>
      sql`select public.rout_oauth_cimd_cache_put(${url}, ${doc === null ? null : JSON.stringify(doc)}::jsonb,
      ${negative}, ${negative ? NEGATIVE_TTL_S : POSITIVE_TTL_S})`,
  ).catch(() => undefined);
}

/**
 * DNS lookup that can only ever answer with the already-validated
 * address set for this exact hostname. Node calls it instead of the
 * system resolver, so the socket connects to a checked IP even if DNS
 * rebinds a millisecond later; SNI/Host/certificate checks still use
 * the hostname (see pinnedHttpsRequest).
 */
export function pinnedLookupFor(hostname: string, addresses: ResolvedAddress[]): LookupFunction {
  const expected = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  return (host, options, callback) => {
    const wanted = options.family
      ? addresses.filter((a) => a.family === options.family)
      : addresses;
    if (host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "") !== expected || wanted.length === 0) {
      const error = Object.assign(new Error(`No validated address for ${host}`), {
        code: "ENOTFOUND",
      });
      (callback as (err: Error) => void)(error);
      return;
    }
    if (options.all) {
      (callback as (err: null, addresses: ResolvedAddress[]) => void)(null, wanted);
    } else {
      const first = wanted[0] as ResolvedAddress;
      (callback as (err: null, address: string, family: number) => void)(
        null,
        first.address,
        first.family,
      );
    }
  };
}

/**
 * Read a body with a hard byte cap: the moment the running total passes
 * maxBytes, abort() tears the request down and null is returned without
 * consuming (or buffering) the rest. Bytes are counted, not UTF-16 code
 * units, and a chunked body without content-length is capped exactly
 * like a declared one.
 */
export async function readCappedBody(
  body: AsyncIterable<Uint8Array>,
  maxBytes: number,
  abort: () => void,
): Promise<Buffer | null> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of body) {
    total += chunk.byteLength;
    if (total > maxBytes) {
      abort();
      return null;
    }
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks, total);
}

/**
 * One HTTPS GET pinned to the validated addresses. The URL keeps the
 * original hostname, servername pins SNI and the certificate identity
 * check to it, and the Host header names it too — only the socket
 * destination comes from the validated set. agent:false forbids socket
 * pooling/reuse across hosts; no credentials, cookies or ambient
 * headers are sent.
 */
function pinnedHttpsRequest(
  url: URL,
  addresses: ResolvedAddress[],
  signal: AbortSignal,
): Promise<IncomingMessage | null> {
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  const isIpLiteral = hostname.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(hostname);
  return new Promise((resolve) => {
    const req = https.request(
      url,
      {
        method: "GET",
        agent: false,
        signal,
        lookup: pinnedLookupFor(hostname, addresses),
        servername: isIpLiteral ? undefined : hostname,
        rejectUnauthorized: true,
        headers: {
          accept: "application/json",
          "accept-encoding": "identity",
          host: url.host,
          connection: "close",
        },
      },
      (res) => resolve(res),
    );
    req.on("error", () => resolve(null));
    req.end();
  });
}

/** Fetch one metadata document with the full SSRF boundary. Null = refused. */
export async function fetchCimdDocument(clientIdUrl: string): Promise<unknown | null> {
  const { validateOutboundUrlWithAddresses } = await import("@/lib/security/ssrf-guard.server");
  let current = clientIdUrl;
  for (let hop = 0; hop <= 2; hop++) {
    // One 5 s budget per hop covering validation, connect and body read.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      let validated: Awaited<ReturnType<typeof validateOutboundUrlWithAddresses>>;
      try {
        validated = await validateOutboundUrlWithAddresses(current, controller.signal);
      } catch {
        return null;
      }
      validated.url.hash = "";
      const res = await pinnedHttpsRequest(validated.url, validated.addresses, controller.signal);
      if (!res) return null;
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        const loc = res.headers["location"];
        res.destroy();
        if (!loc || hop === 2) return null;
        try {
          current = new URL(loc, validated.url).toString();
        } catch {
          return null;
        }
        continue;
      }
      if (status < 200 || status >= 300) {
        res.destroy();
        return null;
      }
      const type = res.headers["content-type"] ?? "";
      if (!/(^|\/)json\b/.test(type)) {
        res.destroy();
        return null;
      }
      const declared = Number(res.headers["content-length"] ?? "0");
      if (declared > MAX_DOC_BYTES) {
        res.destroy();
        controller.abort();
        return null;
      }
      const body = await readCappedBody(res, MAX_DOC_BYTES, () => controller.abort()).catch(
        () => null,
      );
      if (!body || body.byteLength === 0) return null;
      try {
        return JSON.parse(body.toString("utf8")) as unknown;
      } catch {
        return null;
      }
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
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
  const { hitRateLimit } = await import("@/lib/rate-limit-db.server");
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
  const { sql, withDbContext } = await import("@/lib/neon");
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
