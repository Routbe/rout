// @vitest-environment node
/**
 * APP_MODE-elimination preflight gates (option B, step 0): the shared
 * BETTER_AUTH_SECRET must never double as OIDC signing KEK or audit salt,
 * and the first-admin claim must refuse an unpinned ("all"/unset) build.
 * Negative tests first: every case below failed against main fefc7ca.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { currentKek } from "@/lib/oauth/key-seal.server";
import { resolveAuditSalt } from "@/lib/audit-log.server";
import { bootstrapClaimGate } from "@/lib/auth/bootstrap-gate";
import { claimBootstrapAdmin } from "@/lib/auth/owner-admin.server";

afterEach(() => vi.unstubAllEnvs());

describe("OIDC signing KEK: no BETTER_AUTH_SECRET fallback", () => {
  it("hard-fails without ROUT_PROVIDER_SIGNING_KEK even when BETTER_AUTH_SECRET is set", async () => {
    vi.stubEnv("ROUT_PROVIDER_SIGNING_KEK", "");
    vi.stubEnv("BETTER_AUTH_SECRET", "b".repeat(64));
    await expect(currentKek()).rejects.toThrow(/ROUT_PROVIDER_SIGNING_KEK/);
  });

  it("hard-fails on a short KEK instead of deriving one", async () => {
    vi.stubEnv("ROUT_PROVIDER_SIGNING_KEK", "short");
    vi.stubEnv("BETTER_AUTH_SECRET", "b".repeat(64));
    await expect(currentKek()).rejects.toThrow(/ROUT_PROVIDER_SIGNING_KEK/);
  });

  it("uses the dedicated KEK when present", async () => {
    vi.stubEnv("ROUT_PROVIDER_SIGNING_KEK", "k".repeat(48));
    await expect(currentKek()).resolves.toEqual({ material: "k".repeat(48), source: "env" });
  });
});

describe("audit salt: no BETTER_AUTH_SECRET derivation", () => {
  it("returns null (field not stored) when only BETTER_AUTH_SECRET is set", async () => {
    await expect(resolveAuditSalt({ BETTER_AUTH_SECRET: "b".repeat(64) })).resolves.toBeNull();
  });

  it("uses only the dedicated audit secret", async () => {
    await expect(
      resolveAuditSalt({
        ROUT_AUDIT_SIGNING_SECRET: "a".repeat(48),
        BETTER_AUTH_SECRET: "b".repeat(64),
      }),
    ).resolves.toBe("a".repeat(48));
  });
});

describe("claimFirstAdmin gate: pinned mode + configured token", () => {
  const token = "t".repeat(48);
  it.each<[Record<string, string>, string]>([
    [{}, "unset"],
    [{ APP_MODE: "all" }, "all"],
    [{ VITE_APP_MODE: "all" }, "all"],
    [{ APP_MODE: "bogus" }, "invalid"],
    [{ APP_MODE: "admin", VITE_APP_MODE: "public" }, "conflict"],
  ])("refuses unpinned/conflicting mode %o", (env) => {
    expect(bootstrapClaimGate({ ...env, ADMIN_BOOTSTRAP_TOKEN: token }).ok).toBe(false);
  });

  it("refuses a pinned build without a configured token", () => {
    expect(bootstrapClaimGate({ APP_MODE: "admin" }).ok).toBe(false);
    expect(bootstrapClaimGate({ APP_MODE: "admin", ADMIN_BOOTSTRAP_TOKEN: "short" }).ok).toBe(
      false,
    );
  });

  it.each(["public", "admin"])("allows pinned %s with a configured token", (mode) => {
    expect(bootstrapClaimGate({ APP_MODE: mode, ADMIN_BOOTSTRAP_TOKEN: token })).toEqual({
      ok: true,
      mode,
    });
  });

  it("claimBootstrapAdmin refuses before any DB call in all/unset mode, even with the right token", async () => {
    vi.stubEnv("APP_MODE", "");
    vi.stubEnv("VITE_APP_MODE", "");
    vi.stubEnv("ADMIN_BOOTSTRAP_TOKEN", token);
    await expect(claimBootstrapAdmin("user-1", token)).resolves.toBe(false);
    vi.stubEnv("APP_MODE", "all");
    await expect(claimBootstrapAdmin("user-1", token)).resolves.toBe(false);
  });
});
