import { describe, expect, it } from "vitest";
import {
  checkpointKeyId, checkpointMessage, hashAuditUserAgent, hmacSha256Hex,
  parseRequireEd25519, resolveAuditUserAgentSalt, signCheckpoint, verifyCheckpoint,
} from "@/lib/audit-chain";

/**
 * Ed25519 audit-checkpoint migration proofs:
 * - Ed25519 configured => it is the only signer; the legacy HMAC secret
 *   cannot sign a new checkpoint and a broken Ed25519 key never falls
 *   back to HMAC.
 * - ROUT_AUDIT_REQUIRE_ED25519=1 refuses HMAC-only signing outright.
 * - Old checkpoints stay verifiable: legacy HMAC with the secret held
 *   in verify-only custody, Ed25519 only against a pinned public key.
 * - The UA hash salt is separate from every signing key.
 */

const CP = { day: "2026-12-22", lastId: 1234, lastHash: "a".repeat(64), rowCount: 1234 };
const LEGACY_SECRET = "legacy-hmac-secret-for-tests-only-0123456789";

async function ed25519Keypair(): Promise<{ pkcs8: string; publicKey: string }> {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64");
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { pkcs8, publicKey: jwk.x as string };
}

describe("checkpoint signing policy", () => {
  it("signs Ed25519 with kid + public key when configured, ignoring the legacy secret", async () => {
    const { pkcs8, publicKey } = await ed25519Keypair();
    const signed = await signCheckpoint(checkpointMessage(CP), {
      ed25519PrivateKey: pkcs8,
      legacyHmacSecret: LEGACY_SECRET,
    });
    expect(signed.signatureAlg).toBe("ed25519");
    expect(signed.publicKey).toBe(publicKey);
    expect(signed.keyId).toBe(await checkpointKeyId(publicKey));
    // The legacy secret did not produce this signature.
    expect(signed.signature).not.toBe(await hmacSha256Hex(LEGACY_SECRET, checkpointMessage(CP)));
    expect(
      await verifyCheckpoint({ ...CP, ...signed }, { pinnedEd25519PublicKeys: [publicKey] }),
    ).toBe(true);
  });

  it("never falls back to HMAC when the configured Ed25519 key is broken", async () => {
    await expect(
      signCheckpoint(checkpointMessage(CP), {
        ed25519PrivateKey: "not-a-real-pkcs8-key",
        legacyHmacSecret: LEGACY_SECRET,
      }),
    ).rejects.toThrow(/refusing HMAC fallback/);
  });

  it("refuses HMAC-only signing when Ed25519 is required", async () => {
    await expect(
      signCheckpoint(checkpointMessage(CP), {
        legacyHmacSecret: LEGACY_SECRET,
        requireEd25519: true,
      }),
    ).rejects.toThrow(/refusing HMAC checkpoint signing/);
  });

  it("still signs legacy HMAC pre-migration (no Ed25519 key, not required)", async () => {
    const signed = await signCheckpoint(checkpointMessage(CP), { legacyHmacSecret: LEGACY_SECRET });
    expect(signed).toMatchObject({ signatureAlg: "hmac-sha256", publicKey: null, keyId: null });
    expect(signed.signature).toBe(await hmacSha256Hex(LEGACY_SECRET, checkpointMessage(CP)));
  });

  it("refuses to sign with no key material at all", async () => {
    await expect(signCheckpoint(checkpointMessage(CP), {})).rejects.toThrow(/missing/);
  });

  it("parses ROUT_AUDIT_REQUIRE_ED25519 strictly", () => {
    expect(parseRequireEd25519(undefined)).toBe(false);
    expect(parseRequireEd25519("")).toBe(false);
    expect(parseRequireEd25519("0")).toBe(false);
    expect(parseRequireEd25519("1")).toBe(true);
    expect(() => parseRequireEd25519("true")).toThrow();
    expect(() => parseRequireEd25519("yes")).toThrow();
  });
});

describe("checkpoint verification (verify-only custody)", () => {
  it("verifies an old HMAC checkpoint with the custody secret only", async () => {
    // Pre-migration shape: hmac-sha256, no public key, no kid.
    const old = {
      ...CP,
      signature: await hmacSha256Hex(LEGACY_SECRET, checkpointMessage(CP)),
      signatureAlg: "hmac-sha256",
      publicKey: null,
      keyId: null,
    };
    expect(await verifyCheckpoint(old, { legacyHmacSecret: LEGACY_SECRET })).toBe(true);
    // Without the custody secret it is unverifiable; wrong secret fails.
    expect(await verifyCheckpoint(old, {})).toBe(false);
    expect(await verifyCheckpoint(old, { legacyHmacSecret: "wrong-secret" })).toBe(false);
    // A rewritten head fails under the right secret.
    expect(
      await verifyCheckpoint({ ...old, lastHash: "b".repeat(64) }, { legacyHmacSecret: LEGACY_SECRET }),
    ).toBe(false);
    // An HMAC checkpoint smuggling a public key/kid is refused.
    expect(
      await verifyCheckpoint({ ...old, publicKey: "AAAA" }, { legacyHmacSecret: LEGACY_SECRET }),
    ).toBe(false);
  });

  it("verifies Ed25519 only against a pinned public key, never the embedded one alone", async () => {
    const { pkcs8, publicKey } = await ed25519Keypair();
    const signed = await signCheckpoint(checkpointMessage(CP), { ed25519PrivateKey: pkcs8 });
    const cp = { ...CP, ...signed };
    expect(await verifyCheckpoint(cp, { pinnedEd25519PublicKeys: [publicKey] })).toBe(true);
    // No pin, or a different pin: refused even though the embedded key
    // would verify its own signature.
    expect(await verifyCheckpoint(cp, {})).toBe(false);
    const other = await ed25519Keypair();
    expect(await verifyCheckpoint(cp, { pinnedEd25519PublicKeys: [other.publicKey] })).toBe(false);
    // The legacy secret cannot validate an Ed25519 checkpoint.
    expect(await verifyCheckpoint(cp, { legacyHmacSecret: LEGACY_SECRET })).toBe(false);
    // Tampered head and mismatched kid fail under the correct pin.
    expect(
      await verifyCheckpoint({ ...cp, rowCount: 9999 }, { pinnedEd25519PublicKeys: [publicKey] }),
    ).toBe(false);
    expect(
      await verifyCheckpoint(
        { ...cp, keyId: await checkpointKeyId(other.publicKey) },
        { pinnedEd25519PublicKeys: [publicKey] },
      ),
    ).toBe(false);
    // Pre-kid Ed25519 checkpoints (keyId absent) still verify pinned.
    expect(
      await verifyCheckpoint({ ...cp, keyId: null }, { pinnedEd25519PublicKeys: [publicKey] }),
    ).toBe(true);
  });

  it("rejects unknown signature algorithms", async () => {
    expect(
      await verifyCheckpoint(
        { ...CP, signature: "ab".repeat(32), signatureAlg: "rsa", publicKey: null, keyId: null },
        { legacyHmacSecret: LEGACY_SECRET },
      ),
    ).toBe(false);
  });
});

describe("user-agent hash salt separation", () => {
  it("uses the dedicated UA salt, independent of any signing secret", async () => {
    const ua = "Mozilla/5.0 (test)";
    const withSalt = await hashAuditUserAgent(ua, { uaSalt: "ua-salt-value", authSecret: "auth" });
    expect(withSalt).toBe((await hmacSha256Hex("ua-salt-value", ua)).slice(0, 32));
    // Rotating/removing signing secrets cannot change the hash: the
    // resolver never receives them, and the auth fallback is unchanged.
    const fallback = await hashAuditUserAgent(ua, { authSecret: "auth" });
    const derived = await hmacSha256Hex("auth", "rout-audit-visitor-salt-v1");
    expect(fallback).toBe((await hmacSha256Hex(derived, ua)).slice(0, 32));
    expect(withSalt).not.toBe(fallback);
  });

  it("omits the hash when no salt source exists (never a public fallback)", async () => {
    expect(await resolveAuditUserAgentSalt({})).toBeNull();
    expect(await hashAuditUserAgent("Mozilla/5.0", {})).toBeNull();
    expect(await hashAuditUserAgent(null, { uaSalt: "x" })).toBeNull();
    expect(await hashAuditUserAgent("", { uaSalt: "x" })).toBeNull();
  });
});
