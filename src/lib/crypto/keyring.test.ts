import { describe, expect, it } from "vitest";
import {
  keyringSealingEnabled,
  openWithKeyring,
  pepperedHashCandidates,
  readKeyring,
  rewrapWithKeyring,
  sealWithKeyring,
} from "./keyring";

const V1 = "1".repeat(48);
const V2 = "2".repeat(48);
const purpose = { label: "rout-subscriber-aes" };
const GATE = { ROUT_KEYRING_KR2_SEALING: "1" };
const AAD = "subscriber:owner-a:root";
const enc = new TextEncoder();
const b64 = (bytes: Uint8Array) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};

/** Byte-identical legacy seal, as subscriber-crypto did pre-keyring. */
async function legacySeal(plaintext: string) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(`rout-subscriber-aes-v1:${V1}`));
  const key = await crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(AAD) }, key, enc.encode(plaintext),
  );
  return { ciphertext: b64(new Uint8Array(ct)), iv: b64(iv) };
}

describe("keyring kid v1 -> v2", () => {
  it("reads slots: no previous = v1, previous set = current v2", () => {
    expect(readKeyring("FOO_KEY", { FOO_KEY: V1 })?.currentKid).toBe("v1");
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE });
    expect(ring?.currentKid).toBe("v2");
    expect(ring?.materials).toEqual({ v2: V2, v1: V1 });
    expect(readKeyring("FOO_KEY", { FOO_KEY: "short" })).toBeNull();
    expect(readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: "short" })).toBeNull();
    expect(readKeyring("FOO_KEY", {})).toBeNull();
  });

  it("seals tagged with current kid, opens, refuses transplant/unknown kid", async () => {
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    const sealed = await sealWithKeyring(ring, purpose, AAD, "ann@example.org");
    expect(sealed.ciphertext.startsWith("kr2.v2.")).toBe(true);
    expect(await openWithKeyring(ring, purpose, AAD, sealed.ciphertext, sealed.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v2", needsRewrap: false });
    // Transplant to another row (AAD) fails.
    expect(await openWithKeyring(ring, purpose, "subscriber:owner-b:root", sealed.ciphertext, sealed.iv)).toBeNull();
    // Claimed-kid downgrade: relabelling v2 as v1 fails AEAD (kid in AAD+derivation).
    expect(await openWithKeyring(ring, purpose, AAD, sealed.ciphertext.replace("kr2.v2.", "kr2.v1."), sealed.iv)).toBeNull();
    // Unknown kid fails closed, never try-all.
    expect(await openWithKeyring(ring, purpose, AAD, sealed.ciphertext.replace("kr2.v2.", "kr2.v9."), sealed.iv)).toBeNull();
    // v1-only ring cannot open v2.
    const oldRing = readKeyring("FOO_KEY", { FOO_KEY: V1 })!;
    expect(await openWithKeyring(oldRing, purpose, AAD, sealed.ciphertext, sealed.iv)).toBeNull();
  });

  it("legacy untagged rows open during the window and rewrap idempotently", async () => {
    const legacy = await legacySeal("ann@example.org");
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    expect(await openWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v1", needsRewrap: true });
    const rewrapped = await rewrapWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv);
    expect(rewrapped?.ciphertext.startsWith("kr2.v2.")).toBe(true);
    expect((await openWithKeyring(ring, purpose, AAD, rewrapped!.ciphertext, rewrapped!.iv))?.plaintext)
      .toBe("ann@example.org");
    // Idempotent: second rewrap is a byte-identical no-op.
    const again = await rewrapWithKeyring(ring, purpose, AAD, rewrapped!.ciphertext, rewrapped!.iv);
    expect(again).toEqual(rewrapped);
    // Wrong previous material cannot open or rewrap legacy rows.
    const wrong = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: "w".repeat(48), ...GATE })!;
    expect(await rewrapWithKeyring(wrong, purpose, AAD, legacy.ciphertext, legacy.iv)).toBeNull();
  });

  it("pepper candidates: current first, previous still lookup-able", async () => {
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    const candidates = await pepperedHashCandidates(ring, "rout-subscriber-hash", "ann@example.org");
    expect(candidates.map((c) => c.kid)).toEqual(["v2", "v1"]);
    expect(candidates[0]!.hash).not.toBe(candidates[1]!.hash);
    // v1 candidate equals the pre-keyring hash derivation byte-for-byte.
    const key = await crypto.subtle.importKey(
      "raw", enc.encode(`rout-subscriber-hash-v1:${V1}`), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
    );
    const sig = await crypto.subtle.sign("HMAC", key, enc.encode("ann@example.org"));
    const legacyHash = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
    expect(candidates[1]!.hash).toBe(legacyHash);
  });

  it("gate off is a 100% no-op: legacy seal, v1 hash first, rewrap unchanged", async () => {
    expect(keyringSealingEnabled({})).toBe(false);
    expect(keyringSealingEnabled({ ROUT_KEYRING_KR2_SEALING: "true" })).toBe(false);
    expect(keyringSealingEnabled({ ROUT_KEYRING_KR2_SEALING: "1" })).toBe(true);
    // Even with a full rotation window configured, gate off writes
    // only pre-keyring format under the v1 material.
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    expect(ring.sealingEnabled).toBe(false);
    const sealed = await sealWithKeyring(ring, purpose, AAD, "ann@example.org");
    expect(sealed.ciphertext.startsWith("kr2.")).toBe(false);
    expect(sealed.kid).toBe("v1");
    // Rollback proof: a v1-only ring (pre-keyring env) opens it.
    const rollback = readKeyring("FOO_KEY", { FOO_KEY: V1 })!;
    expect((await openWithKeyring(rollback, purpose, AAD, sealed.ciphertext, sealed.iv))?.plaintext)
      .toBe("ann@example.org");
    // Rewrap verifies but writes nothing while the gate is off.
    const legacy = await legacySeal("ann@example.org");
    expect(await rewrapWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv))
      .toEqual({ ciphertext: legacy.ciphertext, iv: legacy.iv, kid: "v1" });
    // Unopenable rows still fail closed, gate or no gate.
    const wrong = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: "w".repeat(48) })!;
    expect(await rewrapWithKeyring(wrong, purpose, AAD, legacy.ciphertext, legacy.iv)).toBeNull();
    // Pepper write hash stays v1; v2 remains a lookup candidate.
    const candidates = await pepperedHashCandidates(ring, "rout-subscriber-hash", "ann@example.org");
    expect(candidates.map((c) => c.kid)).toEqual(["v1", "v2"]);
  });

  it("gate on after gate off: kr2 rows still open with the gate back off", async () => {
    const on = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    const sealed = await sealWithKeyring(on, purpose, AAD, "ann@example.org");
    expect(sealed.ciphertext.startsWith("kr2.v2.")).toBe(true);
    const off = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    expect((await openWithKeyring(off, purpose, AAD, sealed.ciphertext, sealed.iv))?.plaintext)
      .toBe("ann@example.org");
  });
});
