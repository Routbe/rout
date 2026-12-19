/**
 * Central pinned egress guard for every outbound server-side request to a
 * user-influenced host (Mastodon/Fediverse, webhooks, Bluesky discovery,
 * calendars, avatars, RSS, rel=me, ...).
 *
 * Boundary, enforced here and nowhere else:
 * - https only, no credentials, port 443 only;
 * - the hostname is resolved over DoH and EVERY A/AAAA answer must be a
 *   public address (loopback, RFC1918, link-local incl. the cloud metadata
 *   address, CGNAT, ULA and the rest of safe-fetch's blocklist refuse the
 *   whole set; either family failing to resolve fails closed);
 * - the socket is then PINNED to that validated address set through a
 *   custom DNS lookup, so the hostname is never resolved a second time
 *   and DNS rebinding between check and connect cannot steer the socket
 *   inward. TLS SNI, certificate hostname and the Host header still name
 *   the original host;
 * - redirects are refused unless the caller opts into a bounded count;
 *   every hop is revalidated and re-pinned, a redirect that would turn a
 *   non-GET into a GET is refused, a body is never replayed to another
 *   origin, and credential headers never cross origins;
 * - one timeout budget per hop covering validation, connect and body;
 * - the response body is streamed under a hard byte cap and aborted the
 *   moment it passes, so no caller can buffer an unbounded reply.
 *
 * `validateOutboundUrl` remains for shape checks before persisting a URL;
 * it is NOT a fetch boundary on its own — fetch through
 * `pinnedOutboundFetch` / `guardedOutboundFetch`.
 */
import https from "node:https";
import type { IncomingMessage } from "node:http";
import type { LookupFunction } from "node:net";
import { resolvePublicHost, type ResolvedAddress } from "@/lib/safe-fetch.server";

export const OUTBOUND_TIMEOUT_MS = 5000;
export const OUTBOUND_MAX_BYTES = 1024 * 1024;

export class SsrfBlockedError extends Error {
  readonly status = 400;
  constructor(message = "Invalid or restricted host") {
    super(message);
    this.name = "SsrfBlockedError";
  }
}

/** The upstream answered with more bytes than the caller's cap allows. */
export class OutboundTooLargeError extends Error {
  readonly status = 413;
  constructor(message = "Outbound response too large") {
    super(message);
    this.name = "OutboundTooLargeError";
  }
}

const DOMAIN_RE =
  /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$/;

/**
 * Valideert een uitgaande URL. Gooit `SsrfBlockedError` bij elke afwijking.
 * Retourneert de genormaliseerde URL bij succes.
 */
export async function validateOutboundUrl(targetUrl: string, signal?: AbortSignal): Promise<URL> {
  return (await validateOutboundUrlWithAddresses(targetUrl, signal)).url;
}

/**
 * Same boundary as validateOutboundUrl, but also returns the validated
 * address set the connection must be pinned to.
 */
export async function validateOutboundUrlWithAddresses(
  targetUrl: string,
  signal?: AbortSignal,
): Promise<{ url: URL; addresses: ResolvedAddress[] }> {
  let url: URL;
  try {
    url = new URL(targetUrl);
  } catch {
    throw new SsrfBlockedError("Invalid URL");
  }
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new SsrfBlockedError("Only https:// URLs are allowed");
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  // Domeinformaat (letterlijk IP wordt apart via resolvePublicHost gecheckt).
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(host) && !host.includes(":") && !DOMAIN_RE.test(host)) {
    throw new SsrfBlockedError("Invalid host name");
  }
  if (url.port && url.port !== "443") {
    throw new SsrfBlockedError("Non-standard ports are not allowed");
  }
  const addresses = await resolvePublicHost(host, signal);
  if (!addresses) {
    throw new SsrfBlockedError("Invalid or restricted host");
  }
  return { url, addresses };
}

/**
 * DNS lookup that can only ever answer with the already-validated address
 * set for this exact hostname. Node calls it instead of the system
 * resolver, so the socket connects to a checked IP even if DNS rebinds a
 * millisecond later; SNI/Host/certificate checks still use the hostname.
 */
export function pinnedLookupFor(hostname: string, addresses: ResolvedAddress[]): LookupFunction {
  const expected = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  return (host, options, callback) => {
    const wanted = options.family
      ? addresses.filter((a) => a.family === options.family)
      : addresses;
    if (
      host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "") !== expected ||
      wanted.length === 0
    ) {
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
 * consuming (or buffering) the rest.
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

export interface PinnedOutboundOptions {
  /** Per-hop budget: validation + connect + body. Default 5 s. */
  timeoutMs?: number;
  /** Hard response-body cap in bytes. Default 1 MiB. */
  maxBytes?: number;
  /**
   * Redirects to follow, each revalidated and re-pinned. Default 0: the
   * 3xx response is returned to the caller untouched.
   */
  maxRedirects?: number;
  /** Caller cancellation, combined with the per-hop timeout. */
  signal?: AbortSignal;
  /**
   * Extra per-hop gate (e.g. a host allowlist that must also hold after
   * redirects). Returning false refuses the hop before connecting.
   */
  hopAllowed?: (url: URL) => boolean;
}

type PreparedBody = { bytes: Buffer | null; contentType: string | null };

async function prepareBody(body: BodyInit | null | undefined): Promise<PreparedBody> {
  if (body === null || body === undefined) return { bytes: null, contentType: null };
  if (typeof body === "string") return { bytes: Buffer.from(body, "utf8"), contentType: null };
  if (body instanceof URLSearchParams) {
    return {
      bytes: Buffer.from(body.toString(), "utf8"),
      contentType: "application/x-www-form-urlencoded;charset=UTF-8",
    };
  }
  if (body instanceof ArrayBuffer) return { bytes: Buffer.from(body), contentType: null };
  if (ArrayBuffer.isView(body)) {
    return { bytes: Buffer.from(body.buffer, body.byteOffset, body.byteLength), contentType: null };
  }
  if (typeof FormData !== "undefined" && body instanceof FormData) {
    const encoded = new Request("https://placeholder.invalid/", { method: "POST", body });
    return {
      bytes: Buffer.from(await encoded.arrayBuffer()),
      contentType: encoded.headers.get("content-type"),
    };
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    return { bytes: Buffer.from(await body.arrayBuffer()), contentType: body.type || null };
  }
  // Streams and anything else: refuse rather than send unpinned/unbounded.
  throw new SsrfBlockedError("Unsupported outbound body");
}

function pinnedHttpsRequest(
  url: URL,
  addresses: ResolvedAddress[],
  init: { method: string; headers: Headers; body: Buffer | null },
  signal: AbortSignal,
): Promise<IncomingMessage> {
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  const isIpLiteral = hostname.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(hostname);
  const headers: Record<string, string> = {};
  init.headers.forEach((value, key) => {
    headers[key] = value;
  });
  // Host/SNI/cert name the original host; only the socket destination is
  // pinned. Connection: close + agent:false forbid socket pooling across
  // hosts. Accept-Encoding identity keeps the byte cap honest (no gzip
  // expansion after counting) unless the caller asked otherwise.
  headers["host"] = url.host;
  headers["connection"] = "close";
  if (!headers["accept-encoding"]) headers["accept-encoding"] = "identity";
  if (init.body) headers["content-length"] = String(init.body.byteLength);
  else delete headers["content-length"];

  return new Promise((resolve, reject) => {
    const req = https.request(
      url,
      {
        method: init.method,
        agent: false,
        signal,
        lookup: pinnedLookupFor(hostname, addresses),
        servername: isIpLiteral ? undefined : hostname,
        rejectUnauthorized: true,
        headers,
      },
      (res) => resolve(res),
    );
    req.on("error", reject);
    // Bun node:https may not settle the request on AbortSignal alone;
    // destroy explicitly so the per-hop timeout is a hard bound.
    const onAbort = () => req.destroy(new Error("outbound aborted"));
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
    req.once("close", () => signal.removeEventListener("abort", onAbort));
    if (init.body) req.write(init.body);
    req.end();
  });
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/** Header names that carry a credential or signature; stripped cross-origin. */
const CREDENTIAL_HEADER_RE =
  /^(authorization|proxy-authorization|cookie|dpop)$|api[-_]?key|auth|token|secret|signature|credential/i;

/**
 * Fetch a user-influenced https URL through the full pinned boundary.
 * Returns a buffered `Response` (body already read under the cap), so
 * callers keep the fetch API they had. Throws SsrfBlockedError for a
 * refused destination, OutboundTooLargeError past the cap, and the
 * underlying network error otherwise.
 */
export async function pinnedOutboundFetch(
  targetUrl: string,
  init: RequestInit = {},
  options: PinnedOutboundOptions = {},
): Promise<Response> {
  const timeoutMs = options.timeoutMs ?? OUTBOUND_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? OUTBOUND_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? 0;
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  const prepared = await prepareBody(init.body);
  if (prepared.contentType && !headers.has("content-type")) {
    headers.set("content-type", prepared.contentType);
  }
  let current = targetUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const onCallerAbort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) controller.abort();
      else options.signal.addEventListener("abort", onCallerAbort, { once: true });
    }
    const hopT0 = Date.now();
    try {
      const { url, addresses } = await validateOutboundUrlWithAddresses(current, controller.signal);
      console.info(`[proxy-image] step=pinned_validate ms=${Date.now()-hopT0} addresses=${addresses.length}`);
      if (options.hopAllowed && !options.hopAllowed(url)) {
        throw new SsrfBlockedError("Outbound hop not allowed");
      }
      url.hash = "";
      const res = await pinnedHttpsRequest(
        url,
        addresses,
        { method, headers, body: prepared.bytes },
        controller.signal,
      );
      console.info(`[proxy-image] step=pinned_https_response ms=${Date.now()-hopT0} status=${res.statusCode ?? 0}`);
      const status = res.statusCode ?? 0;
      const location = res.headers["location"];
      if (REDIRECT_STATUSES.has(status) && location && hop < maxRedirects) {
        res.destroy();
        let next: URL;
        try {
          next = new URL(location, url);
        } catch {
          throw new SsrfBlockedError("Invalid redirect");
        }
        // A redirect may only continue a GET/HEAD, or a 307/308 replay of
        // the exact request on the SAME origin; never silently turn a
        // POST into a GET, and never replay a body (which may carry a
        // secret) to a host the caller never chose. The next hop's
        // validation enforces https:443 + public + pinned, so an
        // http/private target dies there.
        if (
          method !== "GET" &&
          method !== "HEAD" &&
          (status !== 307 && status !== 308 || next.origin !== url.origin)
        ) {
          throw new SsrfBlockedError("Redirect refused for this method");
        }
        if (next.origin !== url.origin) {
          // Credentials and caller secrets never cross to another
          // origin — not only Authorization/Cookie, but every header
          // whose name says it carries one (x-api-key, signatures, ...).
          for (const name of [...headers.keys()]) {
            if (CREDENTIAL_HEADER_RE.test(name)) headers.delete(name);
          }
        }
        current = next.toString();
        continue;
      }
      const declared = Number(res.headers["content-length"] ?? "0");
      if (Number.isFinite(declared) && declared > maxBytes) {
        res.destroy();
        controller.abort();
        throw new OutboundTooLargeError();
      }
      const body = await readCappedBody(res, maxBytes, () => controller.abort());
      console.info(`[proxy-image] step=pinned_body ms=${Date.now()-hopT0}`);
      if (body === null) throw new OutboundTooLargeError();
      const responseHeaders = new Headers();
      for (const [key, value] of Object.entries(res.headers)) {
        if (value === undefined) continue;
        // Hop-by-hop and length headers describe the wire, not the
        // buffered body we hand back.
        if (["connection", "keep-alive", "transfer-encoding", "content-length"].includes(key)) {
          continue;
        }
        if (Array.isArray(value)) for (const v of value) responseHeaders.append(key, v);
        else responseHeaders.set(key, value);
      }
      const nullBody = status === 204 || status === 205 || status === 304 || method === "HEAD";
      return new Response(nullBody ? null : new Uint8Array(body), {
        status,
        statusText: res.statusMessage ?? "",
        headers: responseHeaders,
      });
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onCallerAbort);
    }
  }
  throw new SsrfBlockedError("Too many redirects");
}

/**
 * Fetch met SSRF-guard, IP-pinning, strikte timeout en body-cap.
 * Redirects worden standaard niet gevolgd: de caller controleert elke
 * nieuwe host opnieuw, of geeft expliciet `maxRedirects` mee.
 */
export async function guardedOutboundFetch(
  targetUrl: string,
  init: RequestInit = {},
  options: PinnedOutboundOptions = {},
): Promise<Response> {
  return pinnedOutboundFetch(targetUrl, init, options);
}
