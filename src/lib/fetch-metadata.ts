/**
 * Fetch Metadata resource-isolation gate (server-side CSRF defence in depth).
 *
 * Mutating requests must be same-origin when a browser labels them:
 * Sec-Fetch-Site must be `same-origin` (or `none`, a user-entered address,
 * which cannot carry a cross-site form/fetch payload), and an Origin header,
 * when present, must match the request origin exactly. `same-site` is NOT
 * enough: user subdomains ([handle].rout.be) carry user content and SameSite
 * cookies would ride a same-site POST to the apex.
 *
 * Non-browser clients send neither header and pass; they cannot be CSRF
 * vectors because they hold no ambient cookies, and every route still does
 * its own auth. The allowlist below is only for endpoints that are
 * cross-site by protocol and authenticate without ambient cookies
 * (webhook signatures, bearer/DPoP tokens, cron secrets, OAuth token
 * endpoints, OID4VP direct_post, Apple form_post callbacks).
 */

const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** Cross-site-by-protocol mutating endpoints (no ambient-cookie auth). */
export const FETCH_METADATA_EXEMPT_PREFIXES = [
  // Signed webhooks / inbound machine callbacks.
  "/api/public/stripe-webhook",
  "/api/v1/payments/stripe-webhook",
  "/api/v1/payments/bunq-webhook",
  "/api/public/webhooks/banking",
  "/api/public/identity/didit-webhook",
  "/api/v1/kyc/didit/webhook",
  "/api/public/telegram/webhook",
  "/api/public/weather-webhook",
  "/api/public/sms/inbound",
  "/api/public/youtube/push",
  "/api/public/email-forward",
  "/api/public/ingest",
  "/api/ingest",
  // Cron: secret-header authenticated, invoked by the platform scheduler.
  "/api/public/cron",
  // OAuth/OIDC protocol endpoints for cross-origin clients (bearer/PKCE).
  "/api/public/oauth/token",
  "/api/public/oauth/introspect",
  "/api/public/oauth/revoke",
  "/api/public/oauth/userinfo",
  "/api/public/oauth/vp/response",
  "/api/public/oid4vci",
  // Apple/OAuth form_post callbacks land cross-site on the auth handler.
  "/api/auth/callback",
  // Magic-link redemption POST: authenticated by the one-time token in the
  // body, never by ambient cookies, and the auth gateway enforces a
  // positive same-origin proof itself (magic-link-confirm.ts) before
  // redeeming. Exact path only — the prefix rule below adds no subpaths
  // that exist. Without this, the browser's form-navigation headers
  // (opaque Origin on a no-referrer document) trip the generic gate and
  // the member can never confirm (proven by the boot e2e code+link flow).
  "/api/auth/magic-link/verify",
  // Public verification + agent lanes: bearer/DPoP, never cookies.
  "/api/badge/verify",
  "/api/mcp",
  "/api/v1/agent",
  "/api/agent",
  "/api/v1/pow",
  // Browser violation reports (same-origin in practice, never cookie-auth).
  "/api/public/reports",
] as const;

export function isFetchMetadataExempt(pathname: string): boolean {
  return FETCH_METADATA_EXEMPT_PREFIXES.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

export type FetchMetadataDecision = { allowed: true } | { allowed: false; reason: string };

export function fetchMetadataDecision(request: Request): FetchMetadataDecision {
  if (!MUTATING.has(request.method.toUpperCase())) return { allowed: true };
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return { allowed: false, reason: "unparseable_url" };
  }
  if (isFetchMetadataExempt(url.pathname)) return { allowed: true };

  const site = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (site && site !== "same-origin" && site !== "none") {
    return { allowed: false, reason: `sec_fetch_site_${site}` };
  }
  const origin = request.headers.get("origin");
  if (origin) {
    let originUrl: URL;
    try {
      originUrl = new URL(origin);
    } catch {
      return { allowed: false, reason: "unparseable_origin" };
    }
    // Behind the proxy the public origin is https even when the internal hop
    // is http; compare hosts exactly and never trust a forwarded scheme here.
    if (originUrl.host.toLowerCase() !== url.host.toLowerCase()) {
      return { allowed: false, reason: "cross_origin" };
    }
  }
  return { allowed: true };
}
