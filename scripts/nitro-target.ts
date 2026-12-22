// Pure Nitro target selection, shared by vite.config.ts and its test.
// Own server only: self-contained dist/ (node-server preset). There is no
// vendor build target; asking for one fails the build closed.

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
  const preset = env["NITRO_PRESET"]?.trim() || "node-server";
  if (preset !== "node-server") {
    throw new Error(`unsupported NITRO_PRESET "${preset}": own-server (node-server) is the only build target`);
  }
  // Static worker assets bypass the app handler, so their isolation
  // headers live in route rules. Without COEP on the worker response, a
  // COEP require-corp document (login/auth/secure) blocks the worker
  // with ERR_BLOCKED_BY_RESPONSE even same-origin — measured in Chromium.
  return {
    preset,
    noExternals: true,
    plugins: ["./scripts/nitro-worker-headers-plugin.ts"],
    output: { dir: "dist" },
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
}
