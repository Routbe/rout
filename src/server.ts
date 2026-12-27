import "./lib/error-capture";
import { installRequestScopedTranslator } from "./lib/i18n-request.server";

import { consumeLastCapturedError } from "./lib/error-capture";
import { renderErrorPage } from "./lib/error-page";
import { withSecureDocumentHeaders } from "./lib/security-headers";
import { ensureRequestNonce } from "./lib/csp-nonce";
import { fetchMetadataDecision } from "./lib/fetch-metadata";
import { redirectDocument, withRedirectBody } from "./lib/seo/redirect-body";
import { originRedirect, withEdgeHeaders } from "./lib/seo/response-edge";
import { installGracefulShutdown } from "./lib/draining";
import { appMode, hostAllowed, serverModeDecision } from "./lib/app-mode";
import { sanitizeSelfhostForwardingHeaders } from "./lib/client-ip";
import { fragmentHopShimHtml, shouldServeFragmentHopShim } from "./lib/fragment-hop";

type ServerEntry = {
  fetch: (
    request: Request,
    opts?: { context?: { nonce?: string } },
  ) => Promise<Response> | Response;
};

// Server renders translate direct i18n.t() calls in the request's own locale.
installRequestScopedTranslator();

// Self-host graceful shutdown: SIGTERM flips /api/readyz to 503 (draining)
// before exit, so Caddy/LB stops routing to this node. No-op on Vercel.
installGracefulShutdown();

let serverEntryPromise: Promise<ServerEntry> | undefined;

async function getServerEntry(): Promise<ServerEntry> {
  if (!serverEntryPromise) {
    serverEntryPromise = import("@tanstack/react-start/server-entry").then(
      (m) => (m.default ?? m) as ServerEntry,
    );
  }
  return serverEntryPromise;
}

// h3 swallows in-handler throws into a normal 500 Response with body
// {"unhandled":true,"message":"HTTPError"} — try/catch alone never fires for those.
async function normalizeCatastrophicSsrResponse(response: Response): Promise<Response> {
  if (response.status < 500) return response;
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) return response;

  const body = await response.clone().text();
  if (!isH3SwallowedErrorBody(body)) return response;

  console.error(consumeLastCapturedError() ?? new Error(`h3 swallowed SSR error: ${body}`));
  return new Response(renderErrorPage(), {
    status: 500,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

function isH3SwallowedErrorBody(body: string): boolean {
  try {
    const payload = JSON.parse(body) as { unhandled?: unknown; message?: unknown };
    return payload.unhandled === true && payload.message === "HTTPError";
  } catch {
    return false;
  }
}

export default {
  async fetch(rawRequest: Request, _env?: unknown, _ctx?: unknown) {
    // Self-host peer trust (src/lib/client-ip.ts): forwarding headers
    // survive only from loopback or the pinned bridge gateway that the
    // 127.0.0.1 DNAT publish presents for host-network Caddy. Every
    // handler below sees the sanitized request.
    const request = sanitizeSelfhostForwardingHeaders(rawRequest);
    const nonce = ensureRequestNonce(request);
    const mode = appMode();
    try {
      // Build-mode isolation at the edge, before any handler, redirect or
      // auth flow: an admin build answers only on rout.dlp.li (every other
      // host, *.vercel.app included, is a hard 421), a public build never
      // answers on the admin origin, admin surfaces are a hard 404 on the
      // public build, and cron endpoints are a hard 404 on the admin build.
      // The host comes from the request URL, never x-forwarded-host.
      const url = new URL(request.url);
      if (!hostAllowed(mode, url.host)) {
        return withEdgeHeaders(
          request,
          new Response(JSON.stringify({ error: "misdirected_request" }), {
            status: 421,
            headers: { "content-type": "application/json", "cache-control": "no-store" },
          }),
          { nonce, mode },
        );
      }
      const decision = serverModeDecision(mode, request.method, url.pathname);
      if (decision.kind === "notFound") {
        return withEdgeHeaders(
          request,
          new Response(JSON.stringify({ error: "not_found" }), {
            status: 404,
            headers: { "content-type": "application/json", "cache-control": "no-store" },
          }),
          { nonce, mode },
        );
      }
      if (decision.kind === "redirect") {
        return withEdgeHeaders(
          request,
          new Response(null, {
            status: 302,
            headers: { location: decision.to, "cache-control": "no-store" },
          }),
          { nonce, mode },
        );
      }
      // Vercel-exit fase 2: u/r member hosts are an atproto+301 edge
      // only, never the full app (no cookies/auth surface on wildcard).
      if (mode !== "admin") {
        const { parseEdgeHost } = await import("./lib/subdomain-edge");
        if (parseEdgeHost(url.host)) {
          const { handleSubdomainEdgeRequest } = await import("./lib/subdomain.server");
          const edgeResponse = await handleSubdomainEdgeRequest(request);
          if (edgeResponse) return withEdgeHeaders(request, edgeResponse, { nonce, mode });
        }
      }
      // Fetch Metadata gate: cross-site/same-site mutating browser requests
      // never reach a handler (allowlist: signed webhooks, bearer lanes,
      // OAuth protocol endpoints — src/lib/fetch-metadata.ts).
      const gate = fetchMetadataDecision(request);
      if (!gate.allowed) {
        return withEdgeHeaders(
          request,
          new Response(JSON.stringify({ error: "cross_site_request_refused" }), {
            status: 403,
            headers: { "content-type": "application/json", "cache-control": "no-store" },
          }),
          { nonce, mode },
        );
      }
      // Caddy's private ask endpoint must not cross page-origin redirects or site auth.
      // Disabled unless the self-host operator explicitly enables it; never returns rows.
      if (new URL(request.url).pathname === "/api/internal/tls-allow") {
        if (request.method !== "GET")
          return withEdgeHeaders(request, new Response(null, { status: 405 }), { nonce, mode });
        const { handleTlsAllow } = await import("./lib/tls-allow.server");
        return withEdgeHeaders(request, await handleTlsAllow(request), { nonce, mode });
      }
      // One origin, no trailing slashes: a permanent 308 before any rendering (SEO S2).
      const target = mode === "admin" ? null : originRedirect(request);
      if (target) {
        const body = request.method === "HEAD" ? null : redirectDocument(target);
        return withEdgeHeaders(
          request,
          new Response(body, {
            status: 308,
            headers: {
              location: target,
              "content-type": "text/html; charset=utf-8",
              "cache-control": "public, max-age=3600",
            },
          }),
          { nonce, mode },
        );
      }
      // Redirect-hop for fragment-secret pages (/sign/<id>,
      // /w/<slug>/ask, /studio/workspaces/claim): a browser document
      // navigation first gets the minimal landing shim (inline nonce
      // script, zero app bundle, Referrer-Policy: no-referrer via the
      // edge headers). The shim stashes the fragment one-shot in
      // sessionStorage and location.replace()s to ?rout-hop=1, so the
      // app document's PerformanceNavigationTiming entry, history and
      // Referer never carry the fragment (src/lib/fragment-hop.ts).
      if (mode !== "admin" && shouldServeFragmentHopShim(request.method, url, request.headers)) {
        return withEdgeHeaders(
          request,
          new Response(fragmentHopShimHtml(nonce), {
            status: 200,
            headers: {
              "content-type": "text/html; charset=utf-8",
              "cache-control": "no-store",
              "referrer-policy": "no-referrer",
            },
          }),
          { nonce, mode },
        );
      }
      const handler = await getServerEntry();
      const response = await handler.fetch(request, { context: { nonce } });
      // /secure/* documents are the only cross-origin-isolated pages (COOP/COEP).
      // Page redirects carry a minimal HTML body so crawlers never see an empty page (SEO S1).
      const normalized = await withRedirectBody(
        request,
        await normalizeCatastrophicSsrResponse(response),
      );
      // X-Robots-Tag and the browser-hardening headers on every response,
      // with the per-request CSP nonce the SSR scripts carry.
      return withEdgeHeaders(request, withSecureDocumentHeaders(request, normalized, nonce), {
        nonce,
        mode,
      });
    } catch (error) {
      console.error(error);
      return withEdgeHeaders(
        request,
        new Response(renderErrorPage(), {
          status: 500,
          headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
        }),
        { nonce, mode },
      );
    }
  },
};
