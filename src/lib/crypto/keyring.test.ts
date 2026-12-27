import { describe, expect, it } from "vitest";
import {
  keyringSealingEnabled,
  openWithContext,
  openWithKeyring,
  padmeLength,
  pepperedHashCandidates,
  readKeyring,
  rewrapWithContext,
  rewrapWithKeyring,
  sealWithContext,
  sealWithKeyring,
  type KeyringContext,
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

describe("kr2 context wire format (mandatory AAD + padding)", () => {
  const ctx: KeyringContext = {
    schemaVer: 1,
    table: "subscribers",
    column: "email_enc",
    rowId: "row-1",
    subjectId: "owner-a",
    purpose: "rout-subscriber-aes",
  };
  const ring = () => readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;

  it("seals and opens only under the exact context", async () => {
    const sealed = await sealWithContext(ring(), purpose, ctx, "ann@example.org");
    expect(sealed?.ciphertext.startsWith("kr2.v2.")).toBe(true);
    expect(await openWithContext(ring(), purpose, ctx, sealed!.ciphertext, sealed!.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v2", needsRewrap: false });
    // Every AAD field is load-bearing: swap any one, AEAD refuses.
    const swaps: KeyringContext[] = [
      { ...ctx, schemaVer: 2 },
      { ...ctx, table: "members" },
      { ...ctx, column: "name_enc" },
      { ...ctx, rowId: "row-2" },
      { ...ctx, subjectId: "owner-b" },
    ];
    for (const swapped of swaps) {
      expect(await openWithContext(ring(), purpose, swapped, sealed!.ciphertext, sealed!.iv)).toBeNull();
    }
    // Purpose must match the derivation label, at seal and open.
    expect(await sealWithContext(ring(), purpose, { ...ctx, purpose: "other" }, "x")).toBeNull();
    expect(await openWithContext(ring(), { label: "other" }, { ...ctx, purpose: "other" },
      sealed!.ciphertext, sealed!.iv)).toBeNull();
    // Field-boundary ambiguity: length prefixes keep "ab"+"c" != "a"+"bc".
    const ab = await sealWithContext(ring(), purpose, { ...ctx, table: "ab", column: "c" }, "x");
    expect(await openWithContext(ring(), purpose, { ...ctx, table: "a", column: "bc" },
      ab!.ciphertext, ab!.iv)).toBeNull();
  });

  it("refuses tampered ciphertext, relabelled kid and legacy values", async () => {
    const sealed = (await sealWithContext(ring(), purpose, ctx, "ann@example.org"))!;
    const raw = atob(sealed.ciphertext.slice("kr2.v2.".length));
    const tampered = `kr2.v2.${b64(Uint8Array.from(raw, (c, i) => c.charCodeAt(0) ^ (i === 0 ? 1 : 0)))}`;
    expect(await openWithContext(ring(), purpose, ctx, tampered, sealed.iv)).toBeNull();
    expect(await openWithContext(ring(), purpose, ctx,
      sealed.ciphertext.replace("kr2.v2.", "kr2.v1."), sealed.iv)).toBeNull();
    expect(await openWithContext(ring(), purpose, ctx,
      sealed.ciphertext.replace("kr2.v2.", "kr2.v9."), sealed.iv)).toBeNull();
    const legacy = await legacySeal("ann@example.org");
    expect(await openWithContext(ring(), purpose, ctx, legacy.ciphertext, legacy.iv)).toBeNull();
    // Cross-path: free-form open cannot read a context seal.
    expect(await openWithKeyring(ring(), purpose, AAD, sealed.ciphertext, sealed.iv)).toBeNull();
  });

  it("gate off seals nothing; invalid context seals nothing", async () => {
    const off = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    expect(await sealWithContext(off, purpose, ctx, "ann@example.org")).toBeNull();
    for (const bad of [
      { ...ctx, schemaVer: 0 }, { ...ctx, schemaVer: 1.5 }, { ...ctx, table: "" },
      { ...ctx, rowId: "a\0b" }, { ...ctx, subjectId: "x".repeat(257) },
    ]) {
      expect(await sealWithContext(ring(), purpose, bad, "x")).toBeNull();
    }
  });

  it("PADME hides exact length within a bucket; fixed buckets are exact", async () => {
    expect(padmeLength(100)).toBe(104);
    expect(padmeLength(1000)).toBe(1024);
    const ctLength = (s: { ciphertext: string }) => atob(s.ciphertext.split(".")[2]!).length;
    const a = (await sealWithContext(ring(), purpose, ctx, "a".repeat(40)))!;
    const b = (await sealWithContext(ring(), purpose, ctx, "b".repeat(55)))!;
    // Framed 44 vs 59 bytes: same 64-byte floor bucket, same ct size
    // (bucket + 16-byte GCM tag), exact lengths not distinguishable.
    expect(ctLength(a)).toBe(64 + 16);
    expect(ctLength(b)).toBe(ctLength(a));
    const fixed = (await sealWithContext(ring(), purpose, ctx, "ann@example.org", "fixed"))!;
    expect(ctLength(fixed)).toBe(256 + 16);
    expect((await openWithContext(ring(), purpose, ctx, fixed.ciphertext, fixed.iv))?.plaintext)
      .toBe("ann@example.org");
    // Above the largest fixed bucket: refuse, never grow silently.
    expect(await sealWithContext(ring(), purpose, ctx, "x".repeat(70_000), "fixed")).toBeNull();
  });

  it("rewrap moves v1 context seals to v2 and is idempotent", async () => {
    const v1Only = readKeyring("FOO_KEY", { FOO_KEY: V1, ...GATE })!;
    const sealed = (await sealWithContext(v1Only, purpose, ctx, "ann@example.org"))!;
    expect(sealed.kid).toBe("v1");
    const rewrapped = await rewrapWithContext(ring(), purpose, ctx, sealed.ciphertext, sealed.iv);
    expect(rewrapped?.kid).toBe("v2");
    expect((await openWithContext(ring(), purpose, ctx, rewrapped!.ciphertext, rewrapped!.iv))?.plaintext)
      .toBe("ann@example.org");
    expect(await rewrapWithContext(ring(), purpose, ctx, rewrapped!.ciphertext, rewrapped!.iv))
      .toEqual(rewrapped);
    // Wrong context cannot rewrap (swap protection on the write path).
    expect(await rewrapWithContext(ring(), purpose, { ...ctx, rowId: "row-2" },
      sealed.ciphertext, sealed.iv)).toBeNull();
  });
});
