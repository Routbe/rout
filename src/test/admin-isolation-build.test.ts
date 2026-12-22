// @vitest-environment node
import { describe, expect, it } from "vitest";
import { validateAppModeEnvironment } from "../../scripts/release-config";

describe("release build mode pin", () => {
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
  it("keeps the vault and PSP KEKs out of the admin build; Transit needs its address", () => {
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "admin", ROUT_VAULT_KEK: "x".repeat(64) }).map((i) => i.key),
    ).toEqual(["ROUT_VAULT_KEK"]);
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "admin", PSP_ENCRYPTION_KEY: "y".repeat(40) }).map((i) => i.key),
    ).toEqual(["PSP_ENCRYPTION_KEY"]);
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "public", ROUT_KEK_PROVIDER: "openbao-transit" }).map((i) => i.key),
    ).toEqual(["OPENBAO_ADDR"]);
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "public", ROUT_KEK_PROVIDER: "openbao-transit", OPENBAO_ADDR: "https://openbao.invalid:8200" }),
    ).toEqual([]);
    expect(
      validateAppModeEnvironment({ VITE_APP_MODE: "public", ROUT_KEK_PROVIDER: "bogus" }).map((i) => i.key),
    ).toEqual(["ROUT_KEK_PROVIDER"]);
    expect(validateAppModeEnvironment({ VITE_APP_MODE: "public", ROUT_KEK_PROVIDER: "env" })).toEqual([]);
  });
});
