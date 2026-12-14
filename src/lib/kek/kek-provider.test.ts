// @vitest-environment node
/**
 * OpenBao Transit KEK provider against the in-memory fake Transit
 * (fake-transit.ts): policy separation rout-app vs rout-admin vs rewrap
 * ceremony, context binding, rotation/rewrap, audit hygiene and every
 * fail-closed configuration rule. No network, no real OpenBao.
 */
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FakeTransit, type FakeRole } from "./fake-transit";
import { kekProvider, kekProviderMode, transitKekId, type KekPurpose } from "./kek-provider.server";
import { KekProviderError } from "./transit-ciphertext";
import type { KekAuditEvent } from "./transit-client.server";
import { decodeTransitWrap, encodeTransitWrap, isTransitWrap } from "./wrap-format";

const PURPOSES: KekPurpose[] = ["vault-seed", "profile-field", "psp", "support-credential"];
const enc = new TextEncoder();

function providerFor(fake: FakeTransit, role: FakeRole, audit?: KekAuditEvent[], mode: "public" | "admin" | "all" = "public") {
  const dir = mkdtempSync(join(tmpdir(), "rout-kek-test-"));
  writeFileSync(join(dir, "role-id"), role);
  writeFileSync(join(dir, "secret-id"), `fake-secret-${role}`);
  return kekProvider(
    {
      ROUT_KEK_PROVIDER: "openbao-transit",
      OPENBAO_ADDR: "https://openbao.invalid:8200",
      OPENBAO_ROLE_ID_FILE: join(dir, "role-id"),
      OPENBAO_SECRET_ID_FILE: join(dir, "secret-id"),
    },
    { transport: fake.transport, audit: audit ? (e) => audit.push(e) : () => undefined, mode },
  );
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("provider selection is fail-closed", () => {
  it("defaults to env, accepts explicit env and openbao-transit, refuses anything else", () => {
    expect(kekProviderMode({})).toBe("env");
    expect(kekProviderMode({ ROUT_KEK_PROVIDER: "env" })).toBe("env");
    expect(kekProviderMode({ ROUT_KEK_PROVIDER: "openbao-transit" })).toBe("openbao-transit");
    for (const bad of ["transit", "vault", "OPENBAO-TRANSIT", "none", "env "]) {
      // Trailing space is trimmed; every other spelling refuses.
      if (bad === "env ") continue;
      expect(() => kekProviderMode({ ROUT_KEK_PROVIDER: bad })).toThrow(KekProviderError);
    }
  });

  it("refuses transit mode while a static KEK is still in the environment", () => {
    for (const extra of [{ ROUT_VAULT_KEK: "x".repeat(64) }, { PSP_ENCRYPTION_KEY: "y".repeat(40) }]) {
      const provider = kekProvider(
        { ROUT_KEK_PROVIDER: "openbao-transit", OPENBAO_ADDR: "https://openbao.invalid:8200", ...extra },
        { mode: "public" },
      );
      for (const purpose of PURPOSES) {
        expect(() => provider.assertAllowed(purpose)).toThrow(KekProviderError);
        expect(provider.configured(purpose)).toBe(false);
      }
    }
  });

  it("refuses env mode with OPENBAO_ADDR set (split-brain configuration)", () => {
    const provider = kekProvider({ OPENBAO_ADDR: "https://openbao.invalid:8200" }, { mode: "public" });
    for (const purpose of PURPOSES) expect(() => provider.assertAllowed(purpose)).toThrow(KekProviderError);
  });

  it("refuses every purpose in admin mode, in both provider modes, even with a KEK planted", () => {
    const envAdmin = kekProvider(
      { ROUT_VAULT_KEK: "x".repeat(64), PSP_ENCRYPTION_KEY: "y".repeat(40) },
      { mode: "admin" },
    );
    const transitAdmin = providerFor(new FakeTransit(), "rout-app", undefined, "admin");
    for (const provider of [envAdmin, transitAdmin]) {
      for (const purpose of PURPOSES) {
        expect(() => provider.assertAllowed(purpose)).toThrow(KekProviderError);
        expect(provider.configured(purpose)).toBe(false);
      }
    }
  });

  it("reports configured only from config presence, per purpose, in env mode", () => {
    const none = kekProvider({}, { mode: "public" });
    expect(PURPOSES.map((p) => none.configured(p))).toEqual([false, false, false, false]);
    const vaultOnly = kekProvider({ ROUT_VAULT_KEK: "x".repeat(64) }, { mode: "public" });
    expect(vaultOnly.configured("vault-seed")).toBe(true);
    expect(vaultOnly.configured("psp")).toBe(false);
    const pspOnly = kekProvider({ PSP_ENCRYPTION_KEY: "y".repeat(40) }, { mode: "public" });
    expect(pspOnly.configured("psp")).toBe(true);
    expect(pspOnly.configured("vault-seed")).toBe(false);
  });
});

describe("transit wrap/unwrap against the fake", () => {
  it("round-trips key material for every purpose and binds it to the context", async () => {
    const fake = new FakeTransit();
    const provider = providerFor(fake, "rout-app");
    const material = new Uint8Array(32).map((_, i) => i + 1);
    for (const purpose of PURPOSES) {
      const context = enc.encode(`rout.test|${purpose}|row-1`);
      const { ciphertext, keyVersion } = await provider.wrap(purpose, context, material);
      expect(ciphertext).toMatch(/^vault:v1:/);
      expect(keyVersion).toBe(1);
      expect(await provider.unwrap(purpose, context, ciphertext)).toEqual(material);
      // Same ciphertext, another row's context: does not open.
      await expect(provider.unwrap(purpose, enc.encode(`rout.test|${purpose}|row-2`), ciphertext)).rejects.toThrow(KekProviderError);
      // Same context, another purpose's key: does not open.
      const other = PURPOSES.find((p) => p !== purpose)!;
      await expect(provider.unwrap(other, context, ciphertext)).rejects.toThrow(KekProviderError);
    }
  });

  it("admin role holds no transit path: wrap and unwrap are denied by policy", async () => {
    const fake = new FakeTransit();
    const audit: KekAuditEvent[] = [];
    const admin = providerFor(fake, "rout-admin", audit);
    const context = enc.encode("rout.test|vault-seed|row-1");
    await expect(admin.wrap("vault-seed", context, new Uint8Array(32))).rejects.toThrow(KekProviderError);
    await expect(admin.unwrap("vault-seed", context, `vault:v1:${"A".repeat(64)}`)).rejects.toThrow(KekProviderError);
    expect(audit.some((e) => e.outcome === "denied" && e.key === "rout-vault-seed")).toBe(true);
  });

  it("app role cannot rewrap; ceremony role can rewrap but cannot decrypt or encrypt", async () => {
    const fake = new FakeTransit();
    const app = providerFor(fake, "rout-app");
    const ceremony = providerFor(fake, "rout-kek-rewrap");
    const context = enc.encode("rout.test|vault-seed|row-1");
    const material = new Uint8Array(32).fill(9);
    const { ciphertext } = await app.wrap("vault-seed", context, material);
    await expect(app.rewrap("vault-seed", context, ciphertext)).rejects.toThrow(KekProviderError);
    await expect(ceremony.unwrap("vault-seed", context, ciphertext)).rejects.toThrow(KekProviderError);
    await expect(ceremony.wrap("vault-seed", context, material)).rejects.toThrow(KekProviderError);
    const rewrapped = await ceremony.rewrap("vault-seed", context, ciphertext);
    expect(rewrapped.keyVersion).toBe(1);
    expect(await app.unwrap("vault-seed", context, rewrapped.ciphertext)).toEqual(material);
  });

  it("rotation + rewrap moves wraps to the new version without plaintext in the ceremony", async () => {
    const fake = new FakeTransit();
    const app = providerFor(fake, "rout-app");
    const ceremony = providerFor(fake, "rout-kek-rewrap");
    const context = enc.encode("rout.test|profile-field|row-1");
    const material = new Uint8Array(32).fill(7);
    const v1 = await app.wrap("profile-field", context, material);
    expect(fake.rotate("rout-profile-field")).toBe(2);
    // New wraps use v2; the v1 wrap still opens (min_decryption_version
    // is raised only after the rewrap sweep completes).
    const fresh = await app.wrap("profile-field", context, material);
    expect(fresh.keyVersion).toBe(2);
    expect(await app.unwrap("profile-field", context, v1.ciphertext)).toEqual(material);
    const rewrapped = await ceremony.rewrap("profile-field", context, v1.ciphertext);
    expect(rewrapped.keyVersion).toBe(2);
    expect(rewrapped.ciphertext).toMatch(/^vault:v2:/);
    expect(await app.unwrap("profile-field", context, rewrapped.ciphertext)).toEqual(material);
    // Rewrap is context-bound too: another row's context refuses.
    await expect(ceremony.rewrap("profile-field", enc.encode("rout.test|profile-field|row-2"), v1.ciphertext)).rejects.toThrow(
      KekProviderError,
    );
  });

  it("audit events carry purpose, key, version and outcome only — never secret material", async () => {
    const fake = new FakeTransit();
    const audit: KekAuditEvent[] = [];
    const provider = providerFor(fake, "rout-app", audit);
    const context = enc.encode("rout.test|psp|user-secret-id");
    const material = new Uint8Array(32).fill(42);
    const { ciphertext } = await provider.wrap("psp", context, material);
    await provider.unwrap("psp", context, ciphertext);
    await expect(provider.unwrap("psp", enc.encode("rout.test|psp|other"), ciphertext)).rejects.toThrow(KekProviderError);
    const serialized = JSON.stringify(audit);
    expect(serialized).not.toContain(ciphertext);
    expect(serialized).not.toContain("user-secret-id");
    expect(serialized).not.toContain(Buffer.from(material).toString("base64"));
    expect(serialized).not.toContain("fake-token");
    expect(serialized).not.toContain("fake-secret");
    for (const event of audit) {
      expect(Object.keys(event).sort()).toEqual(["event", "key", "keyVersion", "op", "outcome", "purpose"]);
    }
  });

  it("refuses a plaintext-http or credentialed OpenBao address", async () => {
    for (const addr of ["http://openbao.invalid:8200", "https://user:pass@openbao.invalid:8200", "https://openbao.invalid:8200/path"]) {
      const provider = kekProvider(
        {
          ROUT_KEK_PROVIDER: "openbao-transit",
          OPENBAO_ADDR: addr,
          OPENBAO_ROLE_ID_FILE: "/run/rout-secrets/role-id",
          OPENBAO_SECRET_ID_FILE: "/run/rout-secrets/secret-id",
        },
        { mode: "public" },
      );
      await expect(provider.wrap("psp", enc.encode("ctx"), new Uint8Array(32))).rejects.toThrow(KekProviderError);
    }
  });
});

describe("RVK2/RFK2 stored wrap format", () => {
  it("encodes, decodes and refuses version or magic mismatches", () => {
    const kekId = transitKekId("transit", "vault-seed");
    const ciphertext = `vault:v3:${"Ab1+/=".repeat(12)}`;
    const blob = encodeTransitWrap("RVK2", kekId, ciphertext);
    expect(new TextDecoder().decode(blob.subarray(0, 4))).toBe("RVK2");
    expect(isTransitWrap(blob, "RVK2")).toBe(true);
    expect(isTransitWrap(blob, "RFK2")).toBe(false);
    const decoded = decodeTransitWrap(blob, "RVK2");
    expect(decoded.kekId).toEqual(kekId);
    expect(decoded.keyVersion).toBe(3);
    expect(decoded.ciphertext).toBe(ciphertext);
    // Header claims v4 while the ciphertext says v3: refused.
    const lying = blob.slice();
    lying[23] = 4;
    expect(() => decodeTransitWrap(lying, "RVK2")).toThrow(KekProviderError);
    expect(() => encodeTransitWrap("RVK2", kekId, "not-a-transit-ciphertext")).toThrow(KekProviderError);
    expect(transitKekId("transit", "vault-seed")).not.toEqual(transitKekId("transit", "psp"));
    expect(transitKekId("transit", "vault-seed")).toEqual(transitKekId("transit", "vault-seed"));
  });
});

describe("policy files in the repo match the fake's policy model", () => {
  const read = (name: string) => readFileSync(join(process.cwd(), "deploy/openbao/policies", name), "utf8");
  const grants = (hcl: string) =>
    [...hcl.matchAll(/path "([^"]+)" \{\s*capabilities = \[([^\]]+)\]/g)].map((m) => ({
      path: m[1]!,
      capabilities: m[2]!.replaceAll('"', "").split(",").map((c) => c.trim()),
    }));

  it("rout-admin grants nothing and denies the whole transit mount", () => {
    const policy = grants(read("rout-admin.hcl"));
    expect(policy.filter((p) => !p.capabilities.includes("deny"))).toEqual([]);
    expect(policy).toContainEqual({ path: "transit/*", capabilities: ["deny"] });
  });

  it("rout-app grants only encrypt/decrypt on the four named keys", () => {
    const policy = grants(read("rout-app.hcl"));
    const allowed = policy.filter((p) => !p.capabilities.includes("deny"));
    expect(allowed.map((p) => p.path).sort()).toEqual(
      ["rout-vault-seed", "rout-profile-field", "rout-psp", "rout-support-credential"]
        .flatMap((k) => [`transit/decrypt/${k}`, `transit/encrypt/${k}`])
        .sort(),
    );
    expect(policy).toContainEqual({ path: "transit/rewrap/*", capabilities: ["deny"] });
    expect(policy).toContainEqual({ path: "sys/*", capabilities: ["deny"] });
  });

  it("rewrap ceremony grants rewrap + key metadata read, never decrypt", () => {
    const policy = grants(read("rout-kek-rewrap.hcl"));
    const allowed = policy.filter((p) => !p.capabilities.includes("deny"));
    expect(allowed.every((p) => p.path.startsWith("transit/rewrap/") || p.path.startsWith("transit/keys/"))).toBe(true);
    expect(policy).toContainEqual({ path: "transit/decrypt/*", capabilities: ["deny"] });
  });

  it("no production module imports the fake Transit", () => {
    const roots = ["src/lib", "src/routes", "scripts", "worker"];
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) walk(path);
        else if (/\.tsx?$/.test(entry.name) && !entry.name.includes(".test.") && entry.name !== "fake-transit.ts") {
          if (readFileSync(path, "utf8").includes("fake-transit")) offenders.push(path);
        }
      }
    };
    for (const root of roots) {
      try {
        walk(join(process.cwd(), root));
      } catch {
        // worker/ may not exist in every checkout shape
      }
    }
    expect(offenders).toEqual([]);
  });
});
