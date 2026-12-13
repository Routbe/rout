// Pure Nitro target selection, shared by vite.config.ts and its test.
// Own server (default): self-contained dist/. Vercel: Nitro writes the Build
// Output API v3 tree to .vercel/output, which Vercel deploys as-is.
/** Vercel region of the Neon database (eu-central-1, Frankfurt). */
export const VERCEL_FUNCTION_REGION = "fra1";

export function nitroTarget(env: Record<string, string | undefined>) {
  const preset = env["NITRO_PRESET"]?.trim() || (env["VERCEL"] ? "vercel" : "node-server");
  const base = { preset, noExternals: true } as const;
  if (preset !== "vercel") return { ...base, output: { dir: "dist" } };
  // No output override: the preset's .vercel/output is the only place Vercel looks.
  // Node runtime is pinned so a Bun-driven build never switches functions to Bun.
  // Crons stay only in vercel.json: Vercel merges them into the deployment itself,
  // so a second copy in .vercel/output/config.json fails the build as a duplicate.
  // Functions run in Frankfurt (fra1), next to Neon (eu-central-1): every app query is one
  // transaction of about six round trips, so Vercel's default iad1 made one Studio load ~70
  // transatlantic round trips and ran into the browser's 8 s timeout.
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
          { src: "^/assets/.*$", headers: assetHeaders("same-origin"), continue: true },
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
