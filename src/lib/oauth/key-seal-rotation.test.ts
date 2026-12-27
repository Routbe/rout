import { afterEach, describe, expect, it, vi } from "vitest";
import {
  kekFingerprint,
  openPrivateJwk,
  openPrivateJwkDual,
  rewrapPrivateJwk,
  sealPrivateJwk,
  type Kek,
} from "./key-seal.server";
import { rotationReason, type SigningKeyMeta } from "./key-rules";

const OLD: Kek = { material: "o".repeat(48), source: "env" };
const NEW: Kek = { material: "n".repeat(48), source: "env" };
const JWK = { kty: "EC", crv: "P-256", x: "synthetic-x", y: "synthetic-y", d: "synthetic-d", kid: "kid-a" };

afterEach(() => vi.unstubAllEnvs());

describe("provider signing KEK v1 -> v2", () => {
  it("dual-open reads previous-KEK rows, rewrap is idempotent", async () => {
    const sealedOld = await sealPrivateJwk("kid-a", JWK, OLD);
    // Current-only open fails; dual-open with _PREVIOUS set succeeds.
    await expect(openPrivateJwk("kid-a", sealedOld.sealed, sealedOld.iv, NEW)).rejects.toThrow();
    vi.stubEnv("ROUT_PROVIDER_SIGNING_KEK_PREVIOUS", OLD.material);
    vi.stubEnv("ROUT_KEYRING_KR2_SEALING", "1");
    expect(await openPrivateJwkDual("kid-a", sealedOld.sealed, sealedOld.iv, NEW)).toEqual(JWK);

    const rewrapped = await rewrapPrivateJwk("kid-a", sealedOld, NEW);
    expect(rewrapped.fingerprint).toBe(await kekFingerprint(NEW));
    expect(await openPrivateJwk("kid-a", rewrapped.sealed, rewrapped.iv, NEW)).toEqual(JWK);
    // Idempotent: already-current row returned byte-identical.
    expect(await rewrapPrivateJwk("kid-a", rewrapped, NEW)).toEqual(rewrapped);
  });

  it("without _PREVIOUS there is no fallback", async () => {
    const sealedOld = await sealPrivateJwk("kid-a", JWK, OLD);
    await expect(openPrivateJwkDual("kid-a", sealedOld.sealed, sealedOld.iv, NEW)).rejects.toThrow();
    await expect(rewrapPrivateJwk("kid-a", sealedOld, NEW)).rejects.toThrow();
  });

  it("rotation window: previous fingerprint does not force key rotation", async () => {
    const now = new Date("2026-12-26T12:00:00Z");
    const active: SigningKeyMeta = {
      kid: "kid-a",
      createdAt: new Date(now.getTime() - 2 * 60 * 60 * 1000),
      retiredAt: null,
      revokedAt: null,
      storage: "sealed",
      kekFingerprint: await kekFingerprint(OLD),
    };
    const currentFp = await kekFingerprint(NEW);
    expect(rotationReason(active, currentFp, now)).toBe("kek_changed");
    expect(rotationReason(active, currentFp, now, await kekFingerprint(OLD))).toBeNull();
    expect(rotationReason(active, currentFp, now, "some-other-fingerprint")).toBe("kek_changed");
  });

  it("gate off: rewrap is a verified no-op even with _PREVIOUS set", async () => {
    const sealedOld = await sealPrivateJwk("kid-a", JWK, OLD);
    vi.stubEnv("ROUT_PROVIDER_SIGNING_KEK_PREVIOUS", OLD.material);
    // Dual-open (read path) still works; rewrap writes nothing.
    expect(await openPrivateJwkDual("kid-a", sealedOld.sealed, sealedOld.iv, NEW)).toEqual(JWK);
    expect(await rewrapPrivateJwk("kid-a", sealedOld, NEW)).toEqual(sealedOld);
    vi.stubEnv("ROUT_KEYRING_KR2_SEALING", "yes");
    expect(await rewrapPrivateJwk("kid-a", sealedOld, NEW)).toEqual(sealedOld);
  });
});
