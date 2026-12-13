import { createStart, createCsrfMiddleware, createMiddleware } from "@tanstack/react-start";

import { ensureRequestNonce } from "./lib/csp-nonce";
import { renderErrorPage } from "./lib/error-page";

/**
 * Per-request CSP nonce: minted in src/server.ts (or here on the dev path),
 * placed on the router so every SSR script tag TanStack renders carries it,
 * and read back by the response edge for the Content-Security-Policy header.
 * This is what lets script-src drop 'unsafe-inline' for 'strict-dynamic'.
 */
const nonceMiddleware = createMiddleware().server(async ({ request, next }) => {
  // The router reads this back via getGlobalStartContext() in getRouter()
  // (src/router.tsx); middleware itself runs outside the start context.
  const nonce = ensureRequestNonce(request);
  return next({ context: { nonce } });
});

const errorMiddleware = createMiddleware().server(async ({ next }) => {
  try {
    return await next();
  } catch (error) {
    if (error != null && typeof error === "object" && "statusCode" in error) {
      throw error;
    }
    console.error(error);
    return new Response(renderErrorPage(), {
      status: 500,
      headers: { "content-type": "text/html; charset=utf-8" },
    });
  }
});

// Start installs this automatically when src/start.ts is absent; defining the
// file opts out, so re-add it explicitly to keep server functions protected
// from cross-site requests.
const csrfMiddleware = createCsrfMiddleware({
  filter: (ctx) => ctx.handlerType === "serverFn",
});

export const startInstance = createStart(() => ({
  requestMiddleware: [nonceMiddleware, errorMiddleware, csrfMiddleware],
}));
