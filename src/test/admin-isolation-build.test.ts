// @vitest-environment node
import { describe, expect, it } from "vitest";
import { nitroTarget } from "../../scripts/nitro-target";
import { validateAppModeEnvironment } from "../../scripts/release-config";

type Route = {
  src?: string;
  status?: number;
  continue?: boolean;
  missing?: { type: string; value: string }[];
  headers?: Record<string, string>;
};

function vercelRoutes(env: Record<string, string | undefined>): Route[] {
  const target = nitroTarget({ ...env, NITRO_PRESET: "vercel" }) as {
    vercel: { config: { routes: Route[] } };
  };
  return target.vercel.config.routes;
}

describe("admin build output routes (static assets bypass the app handler)", () => {
  it("terminates every non-rout.dlp.li host with 421 before the filesystem", () => {
    const routes = vercelRoutes({ VITE_APP_MODE: "admin" });
    expect(routes[0]?.status).toBe(421);
    expect(routes[0]?.missing).toEqual([{ type: "host", value: "rout.dlp.li" }]);
    expect(routes[0]?.continue).toBeUndefined();
    expect(routes[0]?.headers?.["x-robots-tag"]).toBe("noindex, nofollow, noarchive");
    expect(routes[0]?.headers?.["cross-origin-embedder-policy"]).toBe("require-corp");
    expect(routes[0]?.headers?.["cross-origin-embedder-policy-report-only"]).toBeUndefined();
  });
  it("stamps X-Robots-Tag and enforced COEP on every allowed-host response", () => {
    const routes = vercelRoutes({ VITE_APP_MODE: "admin" });
    expect(routes[1]?.continue).toBe(true);
    expect(routes[1]?.headers?.["x-robots-tag"]).toBe("noindex, nofollow, noarchive");
    expect(routes[1]?.headers?.["cross-origin-embedder-policy"]).toBe("require-corp");
    expect(routes[1]?.headers?.["cross-origin-embedder-policy-report-only"]).toBeUndefined();
  });
  it("public build carries no admin host gate", () => {
    const routes = vercelRoutes({ VITE_APP_MODE: "public" });
    expect(routes.some((r) => r.status === 421)).toBe(false);
    expect(routes.some((r) => r.headers?.["x-robots-tag"]?.includes("noarchive"))).toBe(false);
  });
});

describe("Vercel build mode pin", () => {
  it("refuses an unpinned or invalid mode", () => {
    expect(validateAppModeEnvironment({}).map((i) => i.key)).toEqual(["VITE_APP_MODE"]);
    expect(validateAppModeEnvironment({ VITE_APP_MODE: "all" })).toHaveLength(1);
    expect(validateAppModeEnvironment({ APP_MODE: "admin" })).toHaveLength(2);
  });
  it("refuses a server override that disagrees with the build pin", () => {
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "public", APP_MODE: "admin" }).map((i) => i.key),
    ).toEqual(["APP_MODE"]);
  });
  it("accepts both pinned deployments", () => {
    expect(validateAppModeEnvironment({ VITE_APP_MODE: "public" })).toEqual([]);
    expect(validateAppModeEnvironment({ VITE_APP_MODE: "admin", APP_MODE: "admin" })).toEqual([]);
  });
  it("keeps the vault and PSP KEKs out of the admin build and Transit off Vercel", () => {
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "admin", ROUT_VAULT_KEK: "x".repeat(64) }).map((i) => i.key),
    ).toEqual(["ROUT_VAULT_KEK"]);
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "admin", PSP_ENCRYPTION_KEY: "y".repeat(40) }).map((i) => i.key),
    ).toEqual(["PSP_ENCRYPTION_KEY"]);
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "public", ROUT_KEK_PROVIDER: "openbao-transit" }).map((i) => i.key),
    ).toEqual(["ROUT_KEK_PROVIDER"]);
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "public", OPENBAO_ADDR: "https://openbao.invalid:8200" }).map((i) => i.key),
    ).toEqual(["OPENBAO_ADDR"]);
    expect(validateAppModeEnvironment({ VITE_APP_MODE: "public", ROUT_KEK_PROVIDER: "env" })).toEqual([]);
  });
});
