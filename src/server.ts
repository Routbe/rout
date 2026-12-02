import "./lib/error-capture";
import { installRequestScopedTranslator } from "./lib/i18n-request.server";

import { consumeLastCapturedError } from "./lib/error-capture";
import { renderErrorPage } from "./lib/error-page";
import { withSecureDocumentHeaders } from "./lib/security-headers";
import { redirectDocument, withRedirectBody } from "./lib/seo/redirect-body";
import { originRedirect, withEdgeHeaders } from "./lib/seo/response-edge";

type ServerEntry = {
  fetch: (request: Request, env: unknown, ctx: unknown) => Promise<Response> | Response;
};

// Server renders translate direct i18n.t() calls in the request's own locale.
installRequestScopedTranslator();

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
  async fetch(request: Request, env: unknown, ctx: unknown) {
    try {
      // Caddy's private ask endpoint must not cross page-origin redirects or site auth.
      // Disabled unless the self-host operator explicitly enables it; never returns rows.
      if (new URL(request.url).pathname === "/api/internal/tls-allow") {
        if (request.method !== "GET") return new Response(null, { status: 405 });
        const { handleTlsAllow } = await import("./lib/tls-allow.server");
        return handleTlsAllow(request);
      }
      // One origin, no trailing slashes: a permanent 308 before any rendering (SEO S2).
      const target = originRedirect(request);
      if (target) {
        const body = request.method === "HEAD" ? null : redirectDocument(target);
        return withEdgeHeaders(request, new Response(body, {
          status: 308,
          headers: { location: target, "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=3600" },
        }));
      }
      const handler = await getServerEntry();
      const response = await handler.fetch(request, env, ctx);
      // /secure/* documents are the only cross-origin-isolated pages (COOP/COEP).
      // Page redirects carry a minimal HTML body so crawlers never see an empty page (SEO S1).
      const normalized = await withRedirectBody(request, await normalizeCatastrophicSsrResponse(response));
      // X-Robots-Tag and the general security headers on every response (SEO S2); HSTS preload
      // only once ROUT_HSTS_PRELOAD=1 is set after the domain check.
      return withEdgeHeaders(request, withSecureDocumentHeaders(request, normalized), {
        preload: process.env["ROUT_HSTS_PRELOAD"] === "1",
      });
    } catch (error) {
      console.error(error);
      return withEdgeHeaders(request, new Response(renderErrorPage(), {
        status: 500,
        headers: { "content-type": "text/html; charset=utf-8" },
      }));
    }
  },
};
