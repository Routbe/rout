/**
 * Nitro response hook: origin-isolated headers on first-party worker
 * assets. Static assets bypass the app handler (and route rules), and a
 * COEP require-corp document blocks a worker whose response lacks COEP —
 * measured in Chromium as ERR_BLOCKED_BY_RESPONSE on /login submit
 * (crypto-enclave worker). The response hook is the one layer that runs
 * for static assets too, on every preset; Vercel additionally gets the
 * same headers from the Build Output routes in nitro-target.ts, and
 * Caddy repeats them at the self-host edge. Keep the three in step.
 */
import { definePlugin } from "nitro";

const WORKER_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'";
const PDF_WORKER_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none'";

const WORKER_PATH = /^\/assets\/(?:crypto|qr|physics)\.worker-[^/]+\.js$/;
const PDF_WORKER_PATH = /^\/assets\/pdf\.worker\.min-[^/]+\.mjs$/;

export default definePlugin((nitroApp) => {
  nitroApp.hooks.hook("response", (res, event) => {
    const path = event.path.split("?")[0] ?? "";
    const isWorker = WORKER_PATH.test(path);
    const isPdfWorker = PDF_WORKER_PATH.test(path);
    if (!isWorker && !isPdfWorker) return;
    res.headers.set("content-security-policy", isPdfWorker ? PDF_WORKER_CSP : WORKER_CSP);
    res.headers.set("cross-origin-embedder-policy", "require-corp");
    res.headers.set("cross-origin-opener-policy", "same-origin");
    res.headers.set("cross-origin-resource-policy", "same-origin");
    res.headers.set("x-content-type-options", "nosniff");
    res.headers.set("referrer-policy", "no-referrer");
  });
});
