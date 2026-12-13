import { createFileRoute } from "@tanstack/react-router";
import { createHash } from "node:crypto";

/**
 * The dedicated first-party proof-of-work worker at its one fixed path.
 * Served by the app (not a static asset) so its response carries
 * origin-isolated headers on every deployment target: COEP require-corp,
 * CORP same-origin, COOP same-origin, and a worker CSP with
 * connect-src 'none' — wasm-unsafe-eval exists only inside this worker,
 * never on a document. The edge header pass (response-edge.ts) keeps
 * route-set headers, so these win over the document policy.
 * ETag revalidation instead of immutable caching: the path is fixed by
 * the TrustedScriptURL allowlist, so a new engine must be pickable-up
 * without a path change.
 */
export const Route = createFileRoute("/workers/rout-pow.js")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { powWorkerSource, POW_WORKER_CSP } = await import("@/lib/pow-worker-source");
        const source = powWorkerSource();
        const etag = `"${createHash("sha384").update(source).digest("hex").slice(0, 32)}"`;
        const headers = {
          "content-type": "text/javascript; charset=utf-8",
          "cache-control": "public, max-age=0, must-revalidate",
          etag,
          "content-security-policy": POW_WORKER_CSP,
          "cross-origin-embedder-policy": "require-corp",
          "cross-origin-opener-policy": "same-origin",
          "cross-origin-resource-policy": "same-origin",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
        };
        if (request.headers.get("if-none-match") === etag) {
          return new Response(null, { status: 304, headers });
        }
        return new Response(source, { headers });
      },
    },
  },
});
