// Pure Nitro target selection, shared by vite.config.ts and its test.
// Own server (default): self-contained dist/. Vercel: Nitro writes the Build
// Output API v3 tree to .vercel/output, which Vercel deploys as-is.
/** Vercel region of the Neon database (eu-central-1, Frankfurt). */
export const VERCEL_FUNCTION_REGION = "fra1";

/** Origin-isolated headers for first-party worker scripts (see below). */
const WORKER_HEADERS = {
  "content-security-policy":
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'",
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
} as const;

export function nitroTarget(env: Record<string, string | undefined>) {
  const preset = env["NITRO_PRESET"]?.trim() || (env["VERCEL"] ? "vercel" : "node-server");
  // Static worker assets bypass the app handler on every target, so their
  // isolation headers live in route rules (self-host) and in the Vercel
  // Build Output routes below. Without COEP on the worker response, a
  // COEP require-corp document (login/auth/secure) blocks the worker
  // with ERR_BLOCKED_BY_RESPONSE even same-origin — measured in Chromium.
  const base = {
    preset,
    noExternals: true,
    // Response hook that stamps isolation headers on worker assets
    // (static assets bypass route rules; see the plugin file).
    plugins: ["./scripts/nitro-worker-headers-plugin.ts"],
    routeRules: {
      "/assets/crypto.worker-*.js": { headers: { ...WORKER_HEADERS } },
      "/assets/qr.worker-*.js": { headers: { ...WORKER_HEADERS } },
      "/assets/physics.worker-*.js": { headers: { ...WORKER_HEADERS } },
      "/assets/pdf.worker.min-*.mjs": {
        headers: {
          ...WORKER_HEADERS,
          "content-security-policy":
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none'",
        },
      },
    },
  };
  if (preset !== "vercel") return { ...base, output: { dir: "dist" } };
  // No output override: the preset's .vercel/output is the only place Vercel looks.
  // Node runtime is pinned so a Bun-driven build never switches functions to Bun.
  // Crons stay only in vercel.json: Vercel merges them into the deployment itself,
  // so a second copy in .vercel/output/config.json fails the build as a duplicate.
  // Functions run in Frankfurt (fra1), next to Neon (eu-central-1): every app query is one
  // transaction of about six round trips, so Vercel's default iad1 made one Studio load ~70
  // transatlantic round trips and ran into the browser's 8 s timeout.
  // Admin build on Vercel: static assets bypass the app handler, so the
  // host allowlist and the noindex stamp must also live in the Build
  // Output routes. A request whose host is not rout.dlp.li (every
  // *.vercel.app deployment host included) terminates with 421 before
  // the filesystem; the allowed host gets X-Robots-Tag on every response.
  // COEP require-corp is enforced on every admin response too (the admin
  // host embeds nothing third-party; no report-only anywhere), including
  // static assets and the 421 itself — the app edge sets the same value
  // on handler responses, so the two layers agree.
  const adminRoutes =
    env["VITE_APP_MODE"] === "admin" || env["APP_MODE"] === "admin"
      ? [
          {
            src: "^/.*$",
            missing: [{ type: "host", value: "rout.dlp.li" }],
            status: 421,
            headers: {
              "x-robots-tag": "noindex, nofollow, noarchive",
              "cross-origin-embedder-policy": "require-corp",
              "cache-control": "no-store",
              "x-content-type-options": "nosniff",
              "referrer-policy": "no-referrer",
            },
          } as never,
          {
            src: "^/.*$",
            headers: {
              "x-robots-tag": "noindex, nofollow, noarchive",
              "cross-origin-embedder-policy": "require-corp",
            },
            continue: true,
          },
        ]
      : [];
  const assetHeaders = (corp: string) => ({
    "x-content-type-options": "nosniff",
    "cross-origin-resource-policy": corp,
    "referrer-policy": "no-referrer",
    "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  });
  return {
    ...base,
    vercel: {
      functions: { runtime: "nodejs22.x", regions: [VERCEL_FUNCTION_REGION] },
      config: {
        version: 3 as const,
        // Static assets bypass the app handler, so their hardening headers
        // live here in the Build Output config (never in vercel.json).
        routes: [
          ...adminRoutes,
          { src: "^/assets/.*$", headers: assetHeaders("same-origin"), continue: true },
          // First-party workers carry their own origin-isolated policy:
          // wasm-unsafe-eval exists only inside the worker (the crypto
          // enclave compiles its pinned engines there), never on a
          // document, and the enclave/QR/physics workers may not open
          // any network connection at all. The proof-of-work worker is
          // served by the app at /workers/rout-pow.js with the same
          // headers (src/routes/workers.rout-pow[.]js.ts).
          {
            src: "^/assets/(crypto|qr|physics)\\.worker-[^/]+\\.js$",
            headers: {
              "content-security-policy":
                "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'",
              "cross-origin-embedder-policy": "require-corp",
              "cross-origin-opener-policy": "same-origin",
              "cross-origin-resource-policy": "same-origin",
            },
            continue: true,
          },
          {
            src: "^/assets/pdf\\.worker\\.min-[^/]+\\.mjs$",
            headers: {
              "content-security-policy":
                "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none'",
              "cross-origin-embedder-policy": "require-corp",
              "cross-origin-opener-policy": "same-origin",
              "cross-origin-resource-policy": "same-origin",
            },
            continue: true,
          },
          { src: "^/wasm/.*$", headers: assetHeaders("same-origin"), continue: true },
          { src: "^/(fonts|img|icons|logos|press)/.*$", headers: assetHeaders("cross-origin"), continue: true },
          {
            src: "^/.*$",
            has: [{ type: "host", value: "www.rout.be" }],
            headers: {
              ...assetHeaders("same-origin"),
              "cross-origin-opener-policy": "same-origin",
              "x-frame-options": "SAMEORIGIN",
            },
            continue: true,
          } as never,
        ],
      },
    },
  };
}
