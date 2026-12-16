/**
 * Pure browser-hardening header rules (applied in src/server.ts via
 * src/lib/seo/response-edge.ts, covered by tests).
 *
 * Design (docs/security/BROWSER-HARDENING.md):
 * - Strict CSP Level 3: per-request nonce + 'strict-dynamic', no
 *   'unsafe-inline'/'unsafe-eval' in script-src. 'wasm-unsafe-eval' only on
 *   the documentation surfaces where Shiki compiles WebAssembly on the main
 *   thread (proven: src/components/mdx/CodeBlock.tsx -> shiki/bundle/web);
 *   the crypto worker carries its own policy on its script response.
 * - Trusted Types enforced: require-trusted-types-for 'script' with only
 *   strict named policies for code-generated sinks and NO default policy
 *   (src/lib/trusted-types.ts). Dynamic script sinks are removed at the
 *   source (Zod runs jitless, src/lib/zod-jitless.ts), never papered over
 *   with a catch-all createScript.
 * - Framing: 'none' + X-Frame-Options DENY on auth/settings/studio/admin/
 *   console/secure documents. Public profile/tip pages keep frame-ancestors
 *   'self' + SAMEORIGIN only, because Studio preview iframes them
 *   same-origin (src/components/dashboard/ProfileEditor.tsx); the former
 *   cross-host ancestors (www/dlp.li) are gone.
 * - COOP same-origin everywhere; COEP require-corp enforced where no
 *   cross-origin embed can appear (auth/login/secure, and every response
 *   of the admin build, which embeds nothing third-party) and report-only
 *   elsewhere, because public profiles embed third-party frames/media that
 *   do not all send CORP (blocker documented in BROWSER-HARDENING.md).
 * - CORP same-origin, except the explicitly public badge/OG asset routes
 *   that third-party pages embed.
 * - Referrer-Policy no-referrer, HSTS preload value, zero-leak reporting to
 *   our own /api/public/reports endpoint.
 */

export const REPORTING_ENDPOINT = "/api/public/reports";
export const HSTS_VALUE = "max-age=63072000; includeSubDomains; preload";

/** Same-origin framing only (Studio preview); never cross-host, never wildcard. */
export const FRAME_ANCESTORS = "frame-ancestors 'self'";

/** frame-ancestors for a request. The preview flag never widens framing. */
export function frameAncestors(_preview: boolean, pathname = "/"): string {
  return isFrameProofPath(pathname) ? "frame-ancestors 'none'" : FRAME_ANCESTORS;
}

/** Public OIDC endpoints — the only paths that may answer cross-origin. */
export const PUBLIC_OIDC_PATHS = [
  "/.well-known/openid-configuration",
  "/.well-known/jwks.json",
  "/api/public/oauth/token",
  "/api/public/oauth/userinfo",
];

export function isPublicOidcPath(pathname: string): boolean {
  return PUBLIC_OIDC_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

const under = (pathname: string, prefix: string) =>
  pathname === prefix || pathname.startsWith(`${prefix}/`);

/** Sensitive areas that get strict isolation and frame-proofing. */
export const STRICT_PATH_PREFIXES = [
  "/auth",
  "/login",
  "/settings",
  "/studio",
  "/admin",
  "/console",
  "/secure",
];

export function isStrictPath(pathname: string): boolean {
  return STRICT_PATH_PREFIXES.some((p) => under(pathname, p));
}

/** Paths that must never be framed, not even same-origin. */
export function isFrameProofPath(pathname: string): boolean {
  return isStrictPath(pathname);
}

/** Auth surfaces with no cross-origin embeds: COEP can be enforced here. */
export function isCoepEnforcedPath(pathname: string): boolean {
  return under(pathname, "/auth") || under(pathname, "/login") || isSecureDocumentPath(pathname);
}

/** Documentation surfaces where Shiki needs main-thread WebAssembly. */
export function needsWasmUnsafeEval(pathname: string): boolean {
  return under(pathname, "/console/docs") || under(pathname, "/docs");
}

/** Public asset routes third-party pages embed: CORP stays cross-origin there. */
export function isPublicEmbedAssetPath(pathname: string): boolean {
  return (
    under(pathname, "/api/public/badge") ||
    under(pathname, "/api/public/og") ||
    under(pathname, "/brand/og") ||
    pathname === "/favicon.png" ||
    pathname === "/apple-touch-icon.png"
  );
}

export const TRUSTED_TYPES_POLICIES = [
  "rout-svg",
  "rout-style",
  "rout-code",
  "rout-preview",
  // Exact-match createScriptURL allowlist for the app's own workers
  // (src/lib/trusted-types.ts); the Worker constructor is a
  // TrustedScriptURL sink, so without this every worker throws.
  "rout-worker",
] as const;

/**
 * Strict CSP for a path. `nonce` is the per-request nonce also rendered on
 * every SSR script tag (src/start.ts nonce middleware); without one the
 * policy still refuses inline scripts (fail closed, never unsafe-inline).
 */
export function buildContentSecurityPolicy(pathname: string, nonce?: string): string {
  const secure = isSecureDocumentPath(pathname);
  const authOnly = under(pathname, "/auth") || under(pathname, "/login") || secure;
  const scriptSrc = [
    "script-src",
    ...(nonce ? [`'nonce-${nonce}'`] : []),
    "'strict-dynamic'",
    ...(needsWasmUnsafeEval(pathname) && !secure ? ["'wasm-unsafe-eval'"] : []),
  ].join(" ");
  const directives = [
    "default-src 'self'",
    scriptSrc,
    // style-src carries no 'unsafe-inline' anywhere, and style
    // attributes are refused outright on every document — public,
    // studio, auth/secure and the admin build alike. Dynamic styles
    // (user colours, positions, sizes) are delivered by DynStyle: a
    // nonce'd scoped <style> element for SSR/no-JS first paint, CSSOM
    // after hydration and on client mounts (src/components/DynStyle.tsx,
    // BROWSER-HARDENING.md). Style elements need 'self' or the
    // per-request nonce.
    `style-src 'self'${nonce ? ` 'nonce-${nonce}'` : ""}`,
    // Sonner injects its stylesheet as a <style> element at runtime;
    // pin its exact contents by hash (empty placeholder + toast CSS,
    // measured in Chromium) instead of 'unsafe-inline'. A sonner upgrade
    // that changes the CSS fails closed and shows up in the E2E gate.
    `style-src-elem 'self'${nonce ? ` 'nonce-${nonce}'` : ""} 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'sha256-StEaX+se6YS7pqjzrzMIA0KaX9zF/8zAhvQXZAe5epY='`,
    "style-src-attr 'none'",
    secure ? "img-src 'self' data: blob:" : "img-src 'self' data: blob: https:",
    secure ? "media-src 'self' blob:" : "media-src 'self' blob: https:",
    "font-src 'self' data:",
    // connect-src: auth 'self'; strict areas (settings/studio/admin/
    // console) an explicit allowlist - address search (Nominatim) and
    // Stripe.js are the only proven cross-origin fetches there, so a
    // blanket https: was pure exfiltration room. Public pages keep
    // https: for user embeds/widgets. No wss: anywhere: no client
    // code opens a WebSocket (grep-proven), so it only widened the
    // leak surface.
    authOnly
      ? "connect-src 'self'"
      : isStrictPath(pathname)
        ? "connect-src 'self' https://nominatim.openstreetmap.org https://api.stripe.com https://m.stripe.network"
        : "connect-src 'self' https:",
    // Workers are first-party files only (fixed /workers/rout-pow.js or
    // hashed /assets/*.worker-*.js); blob: workers would bypass the
    // TrustedScriptURL allowlist, so they are not allowed anywhere.
    "worker-src 'self'",
        // Strict areas frame only same-origin (Studio preview); embeds
    // live in the public profile document, whose own CSP governs them.
    secure
      ? "frame-src 'none'"
      : isStrictPath(pathname)
        ? "frame-src 'self' blob:"
        : "frame-src 'self' blob: https:",
    authOnly ? "form-action 'self' https:" : "form-action 'self' https:",
    "manifest-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    frameAncestors(false, pathname),
    "require-trusted-types-for 'script'",
    `trusted-types ${TRUSTED_TYPES_POLICIES.join(" ")}`,
    "report-to csp",
    `report-uri ${REPORTING_ENDPOINT}`,
  ];
  if (secure) {
    // /secure/*: no frames in or out, no third-party anything.
    return directives
      .map((d) => (d.startsWith("form-action") ? "form-action 'self'" : d))
      .join("; ");
  }
  return directives.join("; ");
}

/** Every Permissions-Policy feature off, except what the product proves it uses. */
export const PERMISSIONS_POLICY = [
  "accelerometer=()",
  "ambient-light-sensor=()",
  'autoplay=(self "https://www.youtube-nocookie.com" "https://player.vimeo.com" "https://open.spotify.com" "https://w.soundcloud.com")',
  "battery=()",
  "bluetooth=()",
  "browsing-topics=()",
  "camera=()",
  "clipboard-read=()",
  "clipboard-write=(self)",
  "display-capture=()",
  "document-domain=()",
  'encrypted-media=(self "https://www.youtube-nocookie.com" "https://player.vimeo.com")',
  'fullscreen=(self "https://www.youtube-nocookie.com" "https://player.vimeo.com" "https://open.spotify.com")',
  "gamepad=()",
  "geolocation=()",
  "gyroscope=()",
  "hid=()",
  "identity-credentials-get=()",
  "idle-detection=()",
  "local-fonts=()",
  "magnetometer=()",
  "microphone=()",
  "midi=()",
  "nfc=(self)",
  'payment=(self "https://js.stripe.com" "https://hooks.stripe.com")',
  'picture-in-picture=(self "https://www.youtube-nocookie.com" "https://player.vimeo.com")',
  "publickey-credentials-create=(self)",
  "publickey-credentials-get=(self)",
  "screen-wake-lock=()",
  "serial=()",
  "speaker-selection=()",
  "storage-access=()",
  "usb=()",
  "web-share=(self)",
  "window-management=()",
  "xr-spatial-tracking=()",
].join(", ");

export interface SecurityHeaderOptions {
  preview?: boolean;
  nonce?: string;
  /**
   * Admin build (rout.dlp.li): no third-party embed exists on that host,
   * so COEP require-corp is enforced on every response — redirects,
   * errors and /admin included — and report-only never appears.
   */
  adminMode?: boolean;
}

/** Route-aware headers for every response (documents, API, redirects, errors). */
export function securityHeaders(
  isHttps: boolean,
  pathname = "/",
  options: SecurityHeaderOptions = {},
): Record<string, string> {
  const frameProof = isFrameProofPath(pathname);
  const h: Record<string, string> = {
    "Content-Security-Policy": buildContentSecurityPolicy(pathname, options.nonce),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": isPublicEmbedAssetPath(pathname)
      ? "cross-origin"
      : "same-origin",
    "Origin-Agent-Cluster": "?1",
    "Permissions-Policy": PERMISSIONS_POLICY,
    "Referrer-Policy": "no-referrer",
    "Reporting-Endpoints": `csp="${REPORTING_ENDPOINT}", coep="${REPORTING_ENDPOINT}"`,
    "X-Content-Type-Options": "nosniff",
    "X-DNS-Prefetch-Control": "off",
    "X-Frame-Options": frameProof ? "DENY" : "SAMEORIGIN",
    "X-Permitted-Cross-Domain-Policies": "none",
  };
  if (options.adminMode || isCoepEnforcedPath(pathname)) {
    h["Cross-Origin-Embedder-Policy"] = "require-corp";
  } else {
    // Public/studio pages embed third-party frames and media without CORP;
    // measure with report-only until every embed is proxied or CORP-clean.
    h["Cross-Origin-Embedder-Policy-Report-Only"] = 'require-corp; report-to="coep"';
  }
  if (isHttps) h["Strict-Transport-Security"] = HSTS_VALUE;
  return h;
}

/** Vault, recovery and password screens: their own documents, cross-origin isolated. */
export const SECURE_DOCUMENT_PREFIX = "/secure";

export function isSecureDocumentPath(pathname: string): boolean {
  return under(pathname, SECURE_DOCUMENT_PREFIX);
}

/** Headers for a /secure/* document: COOP+COEP enforced, no cache, no referrer. */
export function secureDocumentHeaders(isHttps: boolean, nonce?: string): Record<string, string> {
  const h = securityHeaders(isHttps, SECURE_DOCUMENT_PREFIX, { nonce });
  h["Cache-Control"] = "no-store";
  return h;
}

/** Copies the secure headers onto a /secure/* response (other paths pass through). */
export function withSecureDocumentHeaders(
  request: Request,
  response: Response,
  nonce?: string,
): Response {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return response;
  }
  if (!isSecureDocumentPath(url.pathname)) return response;
  const headers = new Headers(response.headers);
  const https = url.protocol === "https:" || request.headers.get("x-forwarded-proto") === "https";
  for (const [k, v] of Object.entries(secureDocumentHeaders(https, nonce))) headers.set(k, v);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

const SESSION_COOKIE =
  /^(__Host-rout_session|rout_session|__Secure-rout_session|__Host-better-auth\.[^=]*|better-auth\.[^=]*|__Secure-better-auth\.[^=]*)=/i;

/** Problems with a session Set-Cookie header (empty = fine or not a session cookie). */
export function sessionCookieProblems(setCookie: string): string[] {
  if (!SESSION_COOKIE.test(setCookie)) return [];
  const flags = setCookie.toLowerCase();
  const problems: string[] = [];
  if (!setCookie.startsWith("__Host-")) problems.push("__Host- prefix");
  if (!/;\s*httponly/.test(flags)) problems.push("HttpOnly");
  if (!/;\s*secure/.test(flags)) problems.push("Secure");
  if (!/;\s*path=\/(;|$)/.test(flags)) problems.push("Path=/");
  if (/;\s*domain=/.test(flags)) problems.push("no Domain");
  if (!/;\s*samesite=(lax|strict)/.test(flags)) problems.push("SameSite=Lax");
  return problems;
}
