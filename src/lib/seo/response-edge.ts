/**
 * The answer edge (SEO S2/S3), pure and shared by src/server.ts and its tests:
 * origin normalisation (308), X-Robots-Tag, and the general security headers.
 */
import { securityHeaders, isSecureDocumentPath, HSTS_VALUE } from "@/lib/security-headers";
import { requestNonce } from "@/lib/csp-nonce";
import { strippedSearch } from "./tracking-params";
import { ADMIN_ROBOTS_TAG, type AppMode } from "@/lib/app-mode";

export { isTrackingParam } from "./tracking-params";

export const CANONICAL_HOST = "rout.be";

/** Paths that are never indexed, whatever the page says. */
const NOINDEX_PREFIXES = ["/u", "/admin", "/api", "/auth"];
export const NOINDEX_VALUE = "noindex, nofollow";

const underPrefix = (path: string, prefix: string) =>
  path === prefix || path.startsWith(`${prefix}/`);

/** X-Robots-Tag for a response, or null when the page decides itself.
 * An admin build is never indexable: every status, every path. */
export function robotsTagFor(pathname: string, status: number, mode: AppMode = "all"): string | null {
  if (mode === "admin") return ADMIN_ROBOTS_TAG;
  if (status === 404 || status === 410) return NOINDEX_VALUE;
  return NOINDEX_PREFIXES.some((p) => underPrefix(pathname, p)) ? NOINDEX_VALUE : null;
}

/** Dev-server internals that must never be touched by slash normalisation. */
const DEV_PREFIXES = [
  "/@vite",
  "/@fs",
  "/@id",
  "/@react-refresh",
  "/@oj-start",
  "/@tanstack-start",
  "/node_modules/",
  "/src/",
];

function requestHost(request: Request, url: URL): string {
  const direct = url.host.toLowerCase();
  const forwarded = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim().toLowerCase();
  // Forwarded host is proxy metadata, not a destination chosen by the caller.
  // Only the canonical production aliases may differ from the URL host.
  const allowed =
    forwarded === direct || forwarded === CANONICAL_HOST || forwarded === `www.${CANONICAL_HOST}`;
  return forwarded && allowed ? forwarded : direct;
}

function requestProto(request: Request, url: URL): string {
  const direct = url.protocol.replace(/:$/, "");
  const forwarded = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  return forwarded === "http" || forwarded === "https" ? forwarded : direct;
}

/** Paths whose query is never rewritten (protocol endpoints, signed links, tap URLs). */
const KEEP_QUERY_PREFIXES = [
  "/api",
  "/_serverFn",
  "/.well-known",
  "/oauth",
  "/secure",
  "/f",
  "/t",
  "/s",
  "/v",
  "/kaart",
];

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
  // Local liveness/readiness probes must answer on the node itself; a
  // canonical https redirect would send container healthchecks to the
  // public origin instead of proving this process is alive.
  if (url.pathname === "/api/healthz" || url.pathname === "/api/readyz") return null;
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
  const keepQuery =
    KEEP_QUERY_PREFIXES.some((p) => underPrefix(url.pathname, p)) ||
    DEV_PREFIXES.some((p) => url.pathname.startsWith(p));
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

/** HSTS preload value on every HTTPS response (submission is a separate owner step). */
export function hstsValue(_preload = true): string {
  return HSTS_VALUE;
}

/**
 * Adds X-Robots-Tag and the general security headers to every response that does
 * not already carry its own. /secure/* documents get theirs elsewhere.
 */
export function withEdgeHeaders(
  request: Request,
  response: Response,
  options: { preload?: boolean; nonce?: string; mode?: AppMode } = {},
): Response {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return response;
  }
  const headers = new Headers(response.headers);
  const robots = robotsTagFor(url.pathname, response.status, options.mode);
  // Admin mode overrides any route-level tag: no response of an admin
  // build may ever invite indexing, redirects and errors included.
  if (robots && (options.mode === "admin" || !headers.has("x-robots-tag")))
    headers.set("X-Robots-Tag", robots);
  if (!isSecureDocumentPath(url.pathname)) {
    const host = requestHost(request, url);
    const https = requestProto(request, url) === "https";
    const preview = !(host === CANONICAL_HOST || host.endsWith(`.${CANONICAL_HOST}`));
    const nonce = options.nonce ?? requestNonce(request);
    const adminMode = options.mode === "admin";
    for (const [k, v] of Object.entries(
      securityHeaders(https, url.pathname, { preview, nonce, adminMode }),
    )) {
      // HSTS is forced to the preload value; route-specific stricter values
      // for the other headers (e.g. a default-src 'none' confirm page) stay.
      // A route that already enforces COEP (the proof-of-work worker) must
      // not also get the report-only variant stacked on top.
      if (
        k === "Cross-Origin-Embedder-Policy-Report-Only" &&
        headers.has("Cross-Origin-Embedder-Policy")
      ) {
        continue;
      }
      if (k === "Strict-Transport-Security" || !headers.has(k)) headers.set(k, v);
    }
  }
  if (options.mode === "admin") {
    // Zero-compromise on the admin host: COEP require-corp enforced on
    // every response (302 sign-in redirects, /admin, errors, /secure
    // included), no report-only left, and a route-level weaker COEP
    // value never survives — same override rule as the robots stamp.
    headers.delete("Cross-Origin-Embedder-Policy-Report-Only");
    headers.set("Cross-Origin-Embedder-Policy", "require-corp");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
