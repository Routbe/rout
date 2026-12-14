// @vitest-environment node
/**
 * Every KEK call site in both custody worlds: env mode keeps the legacy
 * stored formats byte-identical (Vercel bridge, public behaviour
 * unchanged), transit mode seals RVK2/RFK2/ob2. through the fake Transit,
 * each format refuses to open in the other mode, and admin mode refuses
 * everything while holding no KEK at all.
 */
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { open as openSecretbox, seal as sealSecretbox, encryptionConfigured } from "@/lib/crypto/secretbox.server";
import { credentialSealConfigured, openCredential, sealCredential } from "@/lib/support/credential-seal.server";
import { deriveFieldKek, generateFieldKey, type StoredFieldKey } from "@/lib/profile-private/field-keys";
import { fieldKeyContext, openFieldKeyringWithProvider } from "@/lib/profile-private/field-keys.server";
import { deriveVaultKek } from "@/lib/vault/server-kek";
import { openWithServerKey, sealServerToken } from "@/lib/vault/server-vault.server";
import { VaultDeniedError, type IVaultPort, type WrappedServerKey } from "@/lib/vault/vault-port.server";
import { FakeTransit, type FakeRole } from "./fake-transit";
import { kekProvider } from "./kek-provider.server";
import { KekProviderError } from "./transit-ciphertext";
import { encodeTransitWrap } from "./wrap-format";

const VAULT_KEK = "V".repeat(64);
const PSP_KEY = "P".repeat(40);

function transitProvider(fake: FakeTransit, role: FakeRole = "rout-app", mode: "public" | "admin" = "public") {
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
    { transport: fake.transport, audit: () => undefined, mode },
  );
}

function envProvider(mode: "public" | "admin" = "public") {
  return kekProvider({ ROUT_VAULT_KEK: VAULT_KEK, PSP_ENCRYPTION_KEY: PSP_KEY }, { mode });
}

afterEach(() => {
  vi.unstubAllEnvs();
  delete process.env["ROUT_VAULT_KEK"];
  delete process.env["PSP_ENCRYPTION_KEY"];
  delete process.env["ROUT_KEK_PROVIDER"];
  delete process.env["OPENBAO_ADDR"];
});

describe("PSP secretbox", () => {
  it("env mode keeps the legacy format and round-trips", async () => {
    process.env["PSP_ENCRYPTION_KEY"] = PSP_KEY;
    const sealed = await sealSecretbox("sk_live_example", "user-1:stripe", { provider: envProvider() });
    expect(sealed.ciphertext).not.toMatch(/^ob2\./);
    expect(await openSecretbox(sealed.ciphertext, sealed.iv, "user-1:stripe", { provider: envProvider() })).toBe("sk_live_example");
    await expect(openSecretbox(sealed.ciphertext, sealed.iv, "user-2:stripe", { provider: envProvider() })).rejects.toThrow();
  });

  it("transit mode seals an ob2. DEK envelope; legacy refuses there and ob2. refuses in env mode", async () => {
    process.env["PSP_ENCRYPTION_KEY"] = PSP_KEY;
    const legacy = await sealSecretbox("sk_live_example", "user-1:stripe", { provider: envProvider() });
    delete process.env["PSP_ENCRYPTION_KEY"];
    const fake = new FakeTransit();
    const transit = transitProvider(fake);
    const sealed = await sealSecretbox("sk_live_example", "user-1:stripe", { provider: transit });
    expect(sealed.ciphertext).toMatch(/^ob2\./);
    expect(await openSecretbox(sealed.ciphertext, sealed.iv, "user-1:stripe", { provider: transit })).toBe("sk_live_example");
    await expect(openSecretbox(sealed.ciphertext, sealed.iv, "user-2:stripe", { provider: transit })).rejects.toThrow();
    // Anti-downgrade both ways.
    await expect(openSecretbox(legacy.ciphertext, legacy.iv, "user-1:stripe", { provider: transit })).rejects.toThrow(KekProviderError);
    process.env["PSP_ENCRYPTION_KEY"] = PSP_KEY;
    await expect(openSecretbox(sealed.ciphertext, sealed.iv, "user-1:stripe", { provider: envProvider() })).rejects.toThrow(KekProviderError);
  });

  it("admin mode seals and opens nothing, configured is false", async () => {
    process.env["PSP_ENCRYPTION_KEY"] = PSP_KEY;
    const sealed = await sealSecretbox("sk_live_example", "user-1:stripe", { provider: envProvider() });
    const admin = envProvider("admin");
    expect(encryptionConfigured(admin)).toBe(false);
    await expect(sealSecretbox("x", "user-1:stripe", { provider: admin })).rejects.toThrow(KekProviderError);
    await expect(openSecretbox(sealed.ciphertext, sealed.iv, "user-1:stripe", { provider: admin })).rejects.toThrow(KekProviderError);
  });
});

describe("supporter credential seal", () => {
  it("env legacy and transit ob2. round-trip, cross-mode and admin refuse", async () => {
    process.env["ROUT_VAULT_KEK"] = VAULT_KEK;
    const legacy = await sealCredential("donation-1", "credential-json", { provider: envProvider() });
    expect(legacy.ciphertext).not.toMatch(/^ob2\./);
    expect(await openCredential("donation-1", legacy.ciphertext, legacy.iv, { provider: envProvider() })).toBe("credential-json");
    delete process.env["ROUT_VAULT_KEK"];
    const transit = transitProvider(new FakeTransit());
    const sealed = await sealCredential("donation-1", "credential-json", { provider: transit });
    expect(sealed.ciphertext).toMatch(/^ob2\./);
    expect(await openCredential("donation-1", sealed.ciphertext, sealed.iv, { provider: transit })).toBe("credential-json");
    await expect(openCredential("donation-2", sealed.ciphertext, sealed.iv, { provider: transit })).rejects.toThrow();
    await expect(openCredential("donation-1", legacy.ciphertext, legacy.iv, { provider: transit })).rejects.toThrow(KekProviderError);
    process.env["ROUT_VAULT_KEK"] = VAULT_KEK;
    await expect(openCredential("donation-1", sealed.ciphertext, sealed.iv, { provider: envProvider() })).rejects.toThrow(KekProviderError);
    expect(credentialSealConfigured(envProvider("admin"))).toBe(false);
    await expect(sealCredential("donation-1", "x", { provider: envProvider("admin") })).rejects.toThrow(KekProviderError);
  });
});

describe("profile field key ring", () => {
  it("opens an RFK2 ring in transit mode and refuses it in env mode (and RFK1 in transit mode)", async () => {
    const fake = new FakeTransit();
    const transit = transitProvider(fake);
    const key = new Uint8Array(32).fill(11);
    const kid = new Uint8Array(16).fill(3);
    const { ciphertext } = await transit.wrap("profile-field", fieldKeyContext(1, kid), key);
    const kekId = transit.kekId("profile-field");
    const stored: StoredFieldKey[] = [
      { version: 1, kid, wrapped: encodeTransitWrap("RFK2", kekId, ciphertext), kekId, active: true },
    ];
    const ring = await openFieldKeyringWithProvider(transit, stored);
    expect(ring.activeVersion).toBe(1);
    expect(ring.key(1)).toEqual(key);
    ring.dispose();
    process.env["ROUT_VAULT_KEK"] = VAULT_KEK;
    await expect(openFieldKeyringWithProvider(envProvider(), stored)).rejects.toThrow();

    const kek = deriveFieldKek(VAULT_KEK);
    const legacy = generateFieldKey(kek, 1);
    kek.dispose();
    await expect(
      openFieldKeyringWithProvider(transit, [{ ...legacy.stored, active: true }]),
    ).rejects.toThrow();
    const envRing = await openFieldKeyringWithProvider(envProvider(), [{ ...legacy.stored, active: true }]);
    expect(envRing.key(1)).toEqual(legacy.key);
    envRing.dispose();
  });
});

describe("server vault seed wrap", () => {
  function memoryPort() {
    let active: WrappedServerKey | null = null;
    const envelopes = new Map<string, Uint8Array>();
    const port = {
      activeServerKey: async () => active,
      registerServerKey: async (_caller: unknown, key: WrappedServerKey) => {
        if (active) return false;
        active = key;
        return true;
      },
      serverKey: async (_caller: unknown, kid: Uint8Array) =>
        active && Buffer.from(active.kid).equals(Buffer.from(kid)) ? active : null,
      systemServerKey: async (kid: Uint8Array) =>
        active && Buffer.from(active.kid).equals(Buffer.from(kid)) ? active : null,
      storeToken: async (_caller: unknown, kind: string, envelope: Uint8Array) => {
        const ref = `${kind}_${"a".repeat(64)}`;
        envelopes.set(ref, envelope);
        return ref;
      },
    } as unknown as IVaultPort;
    return { port, envelopes, active: () => active };
  }

  it("transit mode registers an RVK2 seed wrap and opens the envelope; env mode refuses the row", async () => {
    const { port, envelopes, active } = memoryPort();
    const transit = transitProvider(new FakeTransit());
    const plain = new TextEncoder().encode("NL91ABNA0417164300");
    const ref = await sealServerToken("00000000-0000-4000-8000-00000000000a", "vtk", "payout_iban", plain, { port, provider: transit });
    const stored = active()!;
    expect(new TextDecoder().decode(stored.wrappedSeed.subarray(0, 4))).toBe("RVK2");
    expect(stored.wrappedSeed.length).toBeGreaterThan(80);
    const envelope = envelopes.get(ref)!;
    const opened = await openWithServerKey("00000000-0000-4000-8000-00000000000a", "vtk", "payout_iban", envelope, { port, provider: transit });
    expect(new TextDecoder().decode(opened)).toBe("NL91ABNA0417164300");
    // The same row under the env provider (planted downgrade) refuses.
    process.env["ROUT_VAULT_KEK"] = VAULT_KEK;
    await expect(
      openWithServerKey("00000000-0000-4000-8000-00000000000a", "vtk", "payout_iban", envelope, { port, kek: deriveVaultKek(VAULT_KEK) }),
    ).rejects.toThrow(VaultDeniedError);
  });

  it("env mode still registers RVK1 exactly as before; transit mode refuses the row", async () => {
    const { port, envelopes, active } = memoryPort();
    process.env["ROUT_VAULT_KEK"] = VAULT_KEK;
    const plain = new TextEncoder().encode("secret-value");
    const ref = await sealServerToken("00000000-0000-4000-8000-00000000000a", "sdm", "card_keys", plain, { port, kek: deriveVaultKek(VAULT_KEK) });
    expect(active()!.wrappedSeed.length).toBe(80);
    expect(new TextDecoder().decode(active()!.wrappedSeed.subarray(0, 4))).toBe("RVK1");
    const envelope = envelopes.get(ref)!;
    const opened = await openWithServerKey("00000000-0000-4000-8000-00000000000a", "sdm", "card_keys", envelope, { port, kek: deriveVaultKek(VAULT_KEK) });
    expect(new TextDecoder().decode(opened)).toBe("secret-value");
    delete process.env["ROUT_VAULT_KEK"];
    const transit = transitProvider(new FakeTransit());
    await expect(openWithServerKey("00000000-0000-4000-8000-00000000000a", "sdm", "card_keys", envelope, { port, provider: transit })).rejects.toThrow(
      VaultDeniedError,
    );
  });

  it("admin mode refuses before the port is touched, KEK or no KEK", async () => {
    const { port } = memoryPort();
    let touched = false;
    const spyPort = new Proxy(port, {
      get: (target, prop) => {
        touched = true;
        return Reflect.get(target, prop);
      },
    });
    process.env["ROUT_VAULT_KEK"] = VAULT_KEK;
    await expect(
      sealServerToken("00000000-0000-4000-8000-00000000000a", "vtk", "payout_iban", new Uint8Array(4), { port: spyPort, provider: envProvider("admin") }),
    ).rejects.toThrow(KekProviderError);
    expect(touched).toBe(false);
  });
});
