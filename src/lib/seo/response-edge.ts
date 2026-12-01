/**
 * The answer edge (SEO S2/S3), pure and shared by src/server.ts and its tests:
 * origin normalisation (308), X-Robots-Tag, and the general security headers.
 */
import { securityHeaders, isSecureDocumentPath } from "@/lib/security-headers";
import { strippedSearch } from "./tracking-params";

export { isTrackingParam } from "./tracking-params";

export const CANONICAL_HOST = "rout.be";

/** Paths that are never indexed, whatever the page says. */
const NOINDEX_PREFIXES = ["/u", "/admin", "/api", "/auth"];
export const NOINDEX_VALUE = "noindex, nofollow";

const underPrefix = (path: string, prefix: string) => path === prefix || path.startsWith(`${prefix}/`);

/** X-Robots-Tag for a response, or null when the page decides itself. */
export function robotsTagFor(pathname: string, status: number): string | null {
  if (status === 404 || status === 410) return NOINDEX_VALUE;
  return NOINDEX_PREFIXES.some((p) => underPrefix(pathname, p)) ? NOINDEX_VALUE : null;
}

/** Dev-server internals that must never be touched by slash normalisation. */
const DEV_PREFIXES = ["/@vite", "/@fs", "/@id", "/@react-refresh", "/@oj-start", "/@tanstack-start", "/node_modules/", "/src/"];

function requestHost(request: Request, url: URL): string {
  const forwarded = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
  return (forwarded || url.host).toLowerCase();
}

function requestProto(request: Request, url: URL): string {
  const forwarded = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  return forwarded || url.protocol.replace(/:$/, "");
}

/** Click and campaign identifiers that never change what a page shows. */
const TRACKING_EXACT = new Set([
  "fbclid", "gclid", "gbraid", "wbraid", "dclid", "msclkid", "yclid", "twclid", "ttclid",
  "li_fat_id", "igshid", "mc_cid", "mc_eid", "_hsenc", "_hsmi", "mkt_tok", "srsltid",
]);
export function isTrackingParam(name: string): boolean {
  const n = name.toLowerCase();
  return n.startsWith("utm_") || TRACKING_EXACT.has(n);
}

/** Paths whose query is never rewritten (protocol endpoints, signed links, tap URLs). */
const KEEP_QUERY_PREFIXES = ["/api", "/_serverFn", "/.well-known", "/oauth", "/auth", "/secure", "/f", "/t", "/s", "/v", "/kaart"];

/** The query without tracking parameters, order of the rest kept; null when nothing changes. */
export function strippedSearch(url: URL): string | null {
  if (!url.search) return null;
  const kept = [...url.searchParams].filter(([k]) => !isTrackingParam(k));
  if (kept.length === [...url.searchParams].length) return null;
  const qs = new URLSearchParams(kept).toString();
  return qs ? `?${qs}` : "";
}

/**
 * Where a page request must permanently go instead (308), or null.
 * - www.rout.be and http://rout.be go to https://rout.be (same path and query);
 * - a trailing slash is removed (except on "/", API, server functions and .well-known);
 * - tracking parameters (utm_*, fbclid, gclid, ...) are removed from page addresses.
 * Only GET/HEAD page requests; other hosts (previews, custom domains) keep their origin.
 */
export function originRedirect(request: Request): string | null {
  if (request.method !== "GET" && request.method !== "HEAD") return null;
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return null;
  }
  const host = requestHost(request, url);
  const proto = requestProto(request, url);
  let path = url.pathname;
  const skipSlash =
    path === "/" ||
    underPrefix(path, "/api") ||
    path.startsWith("/_serverFn") ||
    underPrefix(path, "/.well-known") ||
    DEV_PREFIXES.some((p) => path.startsWith(p));
  let changed = false;
  if (!skipSlash && path.endsWith("/")) {
    path = path.replace(/\/+$/, "") || "/";
    changed = true;
  }
  let search = url.search;
  const keepQuery = KEEP_QUERY_PREFIXES.some((p) => underPrefix(url.pathname, p)) || DEV_PREFIXES.some((p) => url.pathname.startsWith(p));
  const stripped = keepQuery ? null : strippedSearch(url);
  if (stripped !== null) {
    search = stripped;
    changed = true;
  }
  const production = host === CANONICAL_HOST || host === `www.${CANONICAL_HOST}`;
  if (production && (host !== CANONICAL_HOST || proto !== "https")) {
    return `https://${CANONICAL_HOST}${path}${search}`;
  }
  if (!changed) return null;
  return `${proto}://${host}${path}${search}`;
}

/** HSTS preload stays off until the owner confirmed every *.rout.be host serves HTTPS. */
export function hstsValue(preload: boolean): string {
  return preload ? "max-age=63072000; includeSubDomains; preload" : "max-age=31536000; includeSubDomains";
}

/**
 * Adds X-Robots-Tag and the general security headers to every response that does
 * not already carry its own. /secure/* documents get theirs elsewhere.
 */
export function withEdgeHeaders(
  request: Request,
  response: Response,
  options: { preload?: boolean } = {},
): Response {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return response;
  }
  const headers = new Headers(response.headers);
  const robots = robotsTagFor(url.pathname, response.status);
  if (robots && !headers.has("x-robots-tag")) headers.set("X-Robots-Tag", robots);
  if (!isSecureDocumentPath(url.pathname)) {
    const host = requestHost(request, url);
    const https = requestProto(request, url) === "https";
    const preview = !(host === CANONICAL_HOST || host.endsWith(`.${CANONICAL_HOST}`));
    for (const [k, v] of Object.entries(securityHeaders(https, url.pathname, { preview }))) {
      if (!headers.has(k)) headers.set(k, k === "Strict-Transport-Security" ? hstsValue(options.preload === true) : v);
    }
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
