import { readFileSync } from "node:fs";
import { gcmsiv } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  keyringSealingEnabled,
  kr2ContextAad,
  kr2FreeFormAad,
  KR2_S1_SEALING_REQUIRES_RUST_KEY_BROKER,
  kr2S1SealDeterministicConformanceOnly,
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
  type KeyringContextPurpose,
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

/**
 * Construct s1 values for OPEN-path tests via the conformance-only
 * deterministic core with synthetic material. Production seal APIs
 * refuse s1 sealing in V8 (Rust Key-Broker only, hardware AES);
 * these helpers are how a broker-sealed row is simulated here.
 */
let nonceSeed = 0;
const testNonce = () => Uint8Array.from({ length: 12 }, (_, i) => (nonceSeed += 1) + i);
const s1Free = (
  material: string, kid: "v1" | "v2", aad: string, plaintext: string,
  label: string = purpose.label,
) => kr2S1SealDeterministicConformanceOnly({
  material, kid, purposeLabel: label,
  aad: kr2FreeFormAad(kid, label, aad),
  nonce: testNonce(), plaintext: enc.encode(plaintext),
});
const frameFor = (plaintext: string, padding: "padme" | "fixed") => {
  const body = enc.encode(plaintext);
  const total = padding === "fixed"
    ? [256, 1024, 4096, 16384, 65536].find((bucket) => bucket >= 4 + body.length)!
    : Math.max(64, padmeLength(4 + body.length));
  const framed = new Uint8Array(total);
  new DataView(framed.buffer).setUint32(0, body.length);
  framed.set(body, 4);
  return framed;
};
const s1Ctx = (
  material: string, kid: "v1" | "v2", purposeConst: KeyringContextPurpose,
  context: KeyringContext, plaintext: string,
) => kr2S1SealDeterministicConformanceOnly({
  material, kid, purposeLabel: purposeConst.label,
  aad: kr2ContextAad(kid, purposeConst, context),
  nonce: testNonce(), plaintext: frameFor(plaintext, purposeConst.padding),
});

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

  it("production s1 sealing refuses in V8: Rust Key-Broker only", async () => {
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    // Gate on must never seal with pure-JS AES, and never silently
    // downgrade to legacy either: fail closed until broker RPC.
    await expect(sealWithKeyring(ring, purpose, AAD, "ann@example.org"))
      .rejects.toThrow(KR2_S1_SEALING_REQUIRES_RUST_KEY_BROKER);
  });

  it("opens broker-sealed tagged values, refuses transplant/unknown kid", async () => {
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    const sealed = s1Free(V2, "v2", AAD, "ann@example.org");
    expect(sealed.ciphertext.startsWith("kr2.v2.s1.")).toBe(true);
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

  it("legacy untagged rows open; rewrap reseal refuses until broker RPC", async () => {
    const legacy = await legacySeal("ann@example.org");
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    expect(await openWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v1", needsRewrap: true });
    // Resealing to s1 is broker-only: rewrap refuses (null) here
    // instead of resealing with pure-JS AES. A value already at the
    // current kid/suite is still a byte-identical no-op.
    expect(await rewrapWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv)).toBeNull();
    const current = s1Free(V2, "v2", AAD, "ann@example.org");
    expect(await rewrapWithKeyring(ring, purpose, AAD, current.ciphertext, current.iv))
      .toEqual(current);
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
    const sealed = s1Free(V2, "v2", AAD, "ann@example.org");
    expect(sealed.ciphertext.startsWith("kr2.v2.s1.")).toBe(true);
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
  const ctxPurpose: KeyringContextPurpose = { label: "rout-subscriber-aes", padding: "padme" };
  const fixedPurpose: KeyringContextPurpose = { label: "rout-subscriber-aes", padding: "fixed" };

  it("opens only under the exact context; production seal refuses", async () => {
    expect(await sealWithContext(ring(), ctxPurpose, ctx, "ann@example.org")).toBeNull();
    const sealed = s1Ctx(V2, "v2", ctxPurpose, ctx, "ann@example.org");
    expect(sealed?.ciphertext.startsWith("kr2.v2.s1.")).toBe(true);
    expect(await openWithContext(ring(), ctxPurpose, ctx, sealed!.ciphertext, sealed!.iv))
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
      expect(await openWithContext(ring(), ctxPurpose, swapped, sealed!.ciphertext, sealed!.iv)).toBeNull();
    }
    // Purpose must match the derivation label, at seal and open.
    expect(await sealWithContext(ring(), ctxPurpose, { ...ctx, purpose: "other" }, "x")).toBeNull();
    expect(await openWithContext(ring(), { label: "other", padding: "padme" }, { ...ctx, purpose: "other" },
      sealed!.ciphertext, sealed!.iv)).toBeNull();
    // Field-boundary ambiguity: length prefixes keep "ab"+"c" != "a"+"bc".
    const ab = s1Ctx(V2, "v2", ctxPurpose, { ...ctx, table: "ab", column: "c" }, "x");
    expect(await openWithContext(ring(), ctxPurpose, { ...ctx, table: "a", column: "bc" },
      ab!.ciphertext, ab!.iv)).toBeNull();
  });

  it("refuses tampered ciphertext, relabelled kid and legacy values", async () => {
    const sealed = s1Ctx(V2, "v2", ctxPurpose, ctx, "ann@example.org");
    const raw = atob(sealed.ciphertext.slice("kr2.v2.s1.".length));
    const tampered = `kr2.v2.s1.${b64(Uint8Array.from(raw, (c, i) => c.charCodeAt(0) ^ (i === 0 ? 1 : 0)))}`;
    expect(await openWithContext(ring(), ctxPurpose, ctx, tampered, sealed.iv)).toBeNull();
    expect(await openWithContext(ring(), ctxPurpose, ctx,
      sealed.ciphertext.replace("kr2.v2.", "kr2.v1."), sealed.iv)).toBeNull();
    expect(await openWithContext(ring(), ctxPurpose, ctx,
      sealed.ciphertext.replace("kr2.v2.", "kr2.v9."), sealed.iv)).toBeNull();
    const legacy = await legacySeal("ann@example.org");
    expect(await openWithContext(ring(), ctxPurpose, ctx, legacy.ciphertext, legacy.iv)).toBeNull();
    // Cross-path: free-form open cannot read a context seal.
    expect(await openWithKeyring(ring(), purpose, AAD, sealed.ciphertext, sealed.iv)).toBeNull();
  });

  it("gate off seals nothing; invalid context seals nothing", async () => {
    const off = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    expect(await sealWithContext(off, ctxPurpose, ctx, "ann@example.org")).toBeNull();
    for (const bad of [
      { ...ctx, schemaVer: 0 }, { ...ctx, schemaVer: 1.5 }, { ...ctx, table: "" },
      { ...ctx, rowId: "a\0b" }, { ...ctx, subjectId: "x".repeat(257) },
    ]) {
      expect(await sealWithContext(ring(), ctxPurpose, bad, "x")).toBeNull();
    }
  });

  it("PADME hides exact length within a bucket; fixed buckets are exact", async () => {
    expect(padmeLength(100)).toBe(104);
    expect(padmeLength(1000)).toBe(1024);
    const ctLength = (s: { ciphertext: string }) => atob(s.ciphertext.split(".")[3]!).length;
    const a = s1Ctx(V2, "v2", ctxPurpose, ctx, "a".repeat(40));
    const b = s1Ctx(V2, "v2", ctxPurpose, ctx, "b".repeat(55));
    // Framed 44 vs 59 bytes: same 64-byte floor bucket, same ct size
    // (bucket + 16-byte GCM-SIV tag + 32-byte committing tag), exact
    // lengths not distinguishable.
    expect(ctLength(a)).toBe(64 + 16 + 32);
    expect(ctLength(b)).toBe(ctLength(a));
    const fixed = s1Ctx(V2, "v2", fixedPurpose, ctx, "ann@example.org");
    expect(ctLength(fixed)).toBe(256 + 16 + 32);
    expect((await openWithContext(ring(), fixedPurpose, ctx, fixed.ciphertext, fixed.iv))?.plaintext)
      .toBe("ann@example.org");
    // Mode is bound in the AAD: a fixed-mode seal never opens under
    // the padme purpose constant for the same column, and vice versa.
    expect(await openWithContext(ring(), ctxPurpose, ctx, fixed.ciphertext, fixed.iv)).toBeNull();
    expect(await openWithContext(ring(), fixedPurpose, ctx, a.ciphertext, a.iv)).toBeNull();
    // Above the largest fixed bucket: refuse, never grow silently.
    expect(await sealWithContext(ring(), fixedPurpose, ctx, "x".repeat(70_000))).toBeNull();
    // No valid mode in the purpose constant: refuse, never default.
    const bogus = { label: "rout-subscriber-aes", padding: "bogus" as "padme" };
    expect(await sealWithContext(ring(), bogus, ctx, "x")).toBeNull();
  });

  it("context rewrap reseal refuses until broker RPC; current is no-op", async () => {
    const sealed = s1Ctx(V1, "v1", ctxPurpose, ctx, "ann@example.org");
    expect(sealed.kid).toBe("v1");
    expect(await rewrapWithContext(ring(), ctxPurpose, ctx, sealed.ciphertext, sealed.iv))
      .toBeNull();
    const current = s1Ctx(V2, "v2", ctxPurpose, ctx, "ann@example.org");
    expect(await rewrapWithContext(ring(), ctxPurpose, ctx, current.ciphertext, current.iv))
      .toEqual(current);
    // Wrong context cannot rewrap (swap protection on the write path).
    expect(await rewrapWithContext(ring(), ctxPurpose, { ...ctx, rowId: "row-2" },
      sealed.ciphertext, sealed.iv)).toBeNull();
  });

  it("strict canonical unpad: validly-encrypted non-canonical padding refuses", async () => {
    // Craft frames by hand under the real v2 s1 key + context AAD +
    // committing tag, so AEAD and commitment succeed and only the
    // unpad rules can refuse. The length prefix is inside the
    // encrypted frame, as in production seals.
    const lp = (bytes: Uint8Array) => {
      const out = new Uint8Array(4 + bytes.length);
      new DataView(out.buffer).setUint32(0, bytes.length);
      out.set(bytes, 4);
      return out;
    };
    const cat = (parts: Uint8Array[]) => {
      const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
      let offset = 0;
      for (const part of parts) { out.set(part, offset); offset += part.length; }
      return out;
    };
    const craft = async (framed: Uint8Array, padding: string) => {
      const fields = ["v2", "s1", ctx.purpose, padding, String(ctx.schemaVer),
        ctx.table, ctx.column, ctx.rowId, ctx.subjectId];
      const aad = cat([enc.encode("rout-kr2-ctx-v2"),
        ...fields.map((field) => lp(enc.encode(field)))]);
      const key = hkdf(sha256, enc.encode(V2), enc.encode("rout-kr2-s1"),
        cat([enc.encode("rout-kr2-s1-key"), lp(enc.encode("rout-subscriber-aes")), lp(enc.encode("v2"))]), 32);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const baseCt = gcmsiv(key, iv, aad).encrypt(framed);
      const commitment = sha256(cat([enc.encode("rout-kr2-s1-commit"),
        lp(key), lp(iv), lp(aad), lp(baseCt)]));
      return { ciphertext: `kr2.v2.s1.${b64(cat([baseCt, commitment]))}`, iv: b64(iv) };
    };
    const frame = (body: Uint8Array, total: number, prefix = body.length) => {
      const framed = new Uint8Array(total);
      new DataView(framed.buffer).setUint32(0, prefix);
      framed.set(body, 4);
      return framed;
    };
    const body = enc.encode("ann@example.org");
    // Positive control: canonical 64-byte padme frame opens, proving
    // the craft path (key, AAD, prefix) is byte-correct.
    const good = await craft(frame(body, 64), "padme");
    expect((await openWithContext(ring(), ctxPurpose, ctx, good.ciphertext, good.iv))?.plaintext)
      .toBe("ann@example.org");
    const badPadme: Uint8Array[] = [
      // Non-zero padding byte.
      (() => { const f = frame(body, 64); f[63] = 1; return f; })(),
      // Off-bucket totals: larger, one over, and below the floor.
      frame(body, 128), frame(body, 65), frame(body, 32),
      // Length prefix lying beyond the frame.
      frame(body, 64, 1000),
      // Length prefix shorter than the body: tail is non-zero pad.
      frame(body, 64, 3),
      // Invalid UTF-8 body.
      frame(new Uint8Array([0xff, 0xfe]), 64),
    ];
    for (const framed of badPadme) {
      const crafted = await craft(framed, "padme");
      expect(await openWithContext(ring(), ctxPurpose, ctx, crafted.ciphertext, crafted.iv)).toBeNull();
    }
    // Fixed mode: only exact buckets are canonical.
    const goodFixed = await craft(frame(body, 256), "fixed");
    expect((await openWithContext(ring(), fixedPurpose, ctx, goodFixed.ciphertext, goodFixed.iv))?.plaintext)
      .toBe("ann@example.org");
    for (const total of [64, 512, 255]) {
      const crafted = await craft(frame(body, total), "fixed");
      expect(await openWithContext(ring(), fixedPurpose, ctx, crafted.ciphertext, crafted.iv)).toBeNull();
    }
    // Ciphertext tamper in the padding region / length-prefix region
    // fails the committing tag: both are inside the authenticated
    // plaintext and the base ciphertext the commitment hashes.
    const sealed = s1Ctx(V2, "v2", ctxPurpose, ctx, "ann@example.org");
    const raw = atob(sealed.ciphertext.slice("kr2.v2.s1.".length));
    for (const at of [0, 63]) {
      const tampered = `kr2.v2.s1.${b64(Uint8Array.from(raw, (c, i) => c.charCodeAt(0) ^ (i === at ? 1 : 0)))}`;
      expect(await openWithContext(ring(), ctxPurpose, ctx, tampered, sealed.iv)).toBeNull();
    }
  });
});

describe("kr2 suite s1 (AES-256-GCM-SIV + CMT-4 committing tag)", () => {
  const ring = () => readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
  const ctx: KeyringContext = {
    schemaVer: 1, table: "subscribers", column: "email_enc",
    rowId: "row-1", subjectId: "owner-a", purpose: "rout-subscriber-aes",
  };
  const ctxPurpose: KeyringContextPurpose = { label: "rout-subscriber-aes", padding: "padme" };
  const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
  const bodyOf = (ciphertext: string) =>
    Uint8Array.from(atob(ciphertext.split(".")[3]!), (c) => c.charCodeAt(0));

  it("reproduces the language-independent golden vectors byte-exact", async () => {
    // Vectors were generated by an independent Python implementation
    // (cryptography AESGCMSIV + HKDF-SHA256); see
    // docs/security/KR2-S1-WIRE-FORMAT.md. Seal direction is pinned
    // via the deterministic core, open direction via the public API.
    const doc = JSON.parse(
      readFileSync("src/lib/crypto/keyring-vectors.json", "utf8"),
    ) as { spec: string; vectors: Record<string, unknown>[] };
    expect(doc.spec).toBe("rout-kr2-s1");
    expect(doc.vectors.length).toBeGreaterThanOrEqual(5);
    for (const v of doc.vectors) {
      const kid = v["kid"] as "v1" | "v2";
      const label = v["purpose_label"] as string;
      const aad = v["kind"] === "context"
        ? kr2ContextAad(kid, { label, padding: v["padding"] as "padme" | "fixed" },
            v["context"] as KeyringContext)
        : kr2FreeFormAad(kid, label, v["aad"] as string);
      expect(hex(aad)).toBe(v["aad_hex"]);
      const plaintext = v["kind"] === "context"
        ? unhex(v["framed_plaintext_hex"] as string)
        : enc.encode(v["plaintext_utf8"] as string);
      const sealed = kr2S1SealDeterministicConformanceOnly({
        material: v["material"] as string, kid, purposeLabel: label, aad,
        nonce: unhex(v["nonce_hex"] as string), plaintext,
      });
      expect(sealed.ciphertext).toBe(v["ciphertext"]);
      expect(sealed.iv).toBe(v["iv"]);
      const body = bodyOf(sealed.ciphertext);
      expect(hex(body.subarray(0, body.length - 32))).toBe(v["base_ciphertext_hex"]);
      expect(hex(body.subarray(body.length - 32))).toBe(v["commitment_hex"]);
      // Public open path recovers the vector plaintext.
      const opened = v["kind"] === "context"
        ? await openWithContext(ring(), { label, padding: v["padding"] as "padme" | "fixed" },
            v["context"] as KeyringContext, sealed.ciphertext, sealed.iv)
        : await openWithKeyring(ring(), { label }, v["aad"] as string, sealed.ciphertext, sealed.iv);
      expect(opened?.plaintext).toBe(v["plaintext_utf8"]);
      expect(opened?.kid).toBe(kid);
    }
  });

  it("nonce misuse leaks only tuple equality, never keystream XOR", async () => {
    const nonce = new Uint8Array(12).fill(9);
    const seal = (aad: string, plaintext: string) => kr2S1SealDeterministicConformanceOnly({
      material: V2, kid: "v2", purposeLabel: purpose.label,
      aad: kr2FreeFormAad("v2", purpose.label, aad), nonce, plaintext: enc.encode(plaintext),
    });
    const a = seal(AAD, "ann@example.org");
    const b = seal(AAD, "bob@example.org");
    // Same key + nonce + AAD, different plaintext: bodies differ and
    // their XOR is not the plaintext XOR (no reused keystream, the
    // AES-GCM nonce-reuse failure). Both still open.
    const bodyA = bodyOf(a.ciphertext), bodyB = bodyOf(b.ciphertext);
    const ptXor = enc.encode("ann@example.org").map((x, i) => x ^ enc.encode("bob@example.org")[i]!);
    expect(bodyA.subarray(0, 15).map((x, i) => x ^ bodyB[i]!)).not.toEqual(ptXor);
    expect((await openWithKeyring(ring(), purpose, AAD, a.ciphertext, a.iv))?.plaintext)
      .toBe("ann@example.org");
    expect((await openWithKeyring(ring(), purpose, AAD, b.ciphertext, b.iv))?.plaintext)
      .toBe("bob@example.org");
    // Identical tuple is deterministic: equality is the only leak,
    // which is the MRAE bound. Random nonces in production seals
    // keep even that from triggering.
    expect(seal(AAD, "ann@example.org")).toEqual(a);
    // Same nonce under another AAD is an independent seal.
    const c = seal("subscriber:owner-b:root", "ann@example.org");
    expect(c.ciphertext).not.toBe(a.ciphertext);
    expect(await openWithKeyring(ring(), purpose, AAD, c.ciphertext, c.iv)).toBeNull();
  });

  it("commitment binds key, nonce, AAD and base ciphertext", async () => {
    const a = s1Free(V2, "v2", AAD, "ann@example.org");
    const b = s1Free(V2, "v2", "subscriber:owner-b:root", "bob@example.org");
    const bodyA = bodyOf(a.ciphertext), bodyB = bodyOf(b.ciphertext);
    const withBody = (body: Uint8Array) => `kr2.v2.s1.${b64(body)}`;
    // Transplanted committing tag from another seal (same key/kid).
    const transplant = new Uint8Array(bodyA);
    transplant.set(bodyB.subarray(bodyB.length - 32), bodyA.length - 32);
    expect(await openWithKeyring(ring(), purpose, AAD, withBody(transplant), a.iv)).toBeNull();
    // Tampered commitment byte, base-ciphertext byte, nonce byte.
    for (const at of [0, bodyA.length - 1]) {
      const tampered = new Uint8Array(bodyA);
      tampered[at] ^= 1;
      expect(await openWithKeyring(ring(), purpose, AAD, withBody(tampered), a.iv)).toBeNull();
    }
    const badNonce = Uint8Array.from(atob(a.iv), (c) => c.charCodeAt(0));
    badNonce[0] ^= 1;
    expect(await openWithKeyring(ring(), purpose, AAD, a.ciphertext, b64(badNonce))).toBeNull();
    // Wrong material under the claimed kid, kid relabel, suite
    // downgrade (strip .s1) and unknown suite all fail closed.
    const wrong = readKeyring("FOO_KEY", { FOO_KEY: "w".repeat(48), FOO_KEY_PREVIOUS: V1, ...GATE })!;
    expect(await openWithKeyring(wrong, purpose, AAD, a.ciphertext, a.iv)).toBeNull();
    expect(await openWithKeyring(ring(), purpose, AAD,
      a.ciphertext.replace("kr2.v2.s1.", "kr2.v1.s1."), a.iv)).toBeNull();
    expect(await openWithKeyring(ring(), purpose, AAD,
      a.ciphertext.replace("kr2.v2.s1.", "kr2.v2."), a.iv)).toBeNull();
    expect(await openWithKeyring(ring(), purpose, AAD,
      a.ciphertext.replace(".s1.", ".s2."), a.iv)).toBeNull();
    // Non-canonical base64 and truncated bodies are refused, never
    // best-effort decoded.
    expect(await openWithKeyring(ring(), purpose, AAD, `${a.ciphertext}=`, a.iv)).toBeNull();
    expect(await openWithKeyring(ring(), purpose, AAD,
      withBody(bodyA.subarray(0, 47)), a.iv)).toBeNull();
    expect(await openWithKeyring(ring(), purpose, AAD, a.ciphertext,
      b64(new Uint8Array(16)))).toBeNull();
  });

  it("free-form AAD is length-prefixed: no label/AAD boundary confusion", async () => {
    // Under the pre-s1 colon join these two (label, aad) pairs
    // produced the identical AAD string "rout-x:v2:v2:evil".
    const sealed = s1Free(V2, "v2", "v2:evil", "secret", "rout-x");
    expect(sealed.ciphertext.startsWith("kr2.v2.s1.")).toBe(true);
    expect(await openWithKeyring(ring(), { label: "rout-x:v2" }, "evil",
      sealed.ciphertext, sealed.iv)).toBeNull();
    expect((await openWithKeyring(ring(), { label: "rout-x" }, "v2:evil",
      sealed.ciphertext, sealed.iv))?.plaintext).toBe("secret");
  });

  it("pre-s1 kr2 seals dual-open; rewrap upgrade refuses until broker RPC", async () => {
    // Craft pre-s1 seals exactly as the old code did: AES-256-GCM,
    // SHA-256(label-kid:material) derivation, colon-joined AAD.
    const craftOld = async (kid: "v1" | "v2", material: string, aad: string, plaintext: Uint8Array) => {
      const digest = await crypto.subtle.digest(
        "SHA-256", enc.encode(`rout-subscriber-aes-${kid}:${material}`));
      const key = await crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, plaintext as BufferSource);
      return { ciphertext: `kr2.${kid}.${b64(new Uint8Array(ct))}`, iv: b64(iv) };
    };
    // Free-form pre-s1 at the current kid: opens, needs rewrap, and
    // rewrap upgrades the suite even though the kid does not move.
    const oldFree = await craftOld("v2", V2, `rout-subscriber-aes:v2:${AAD}`, enc.encode("ann@example.org"));
    expect(await openWithKeyring(ring(), purpose, AAD, oldFree.ciphertext, oldFree.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v2", needsRewrap: true });
    // Upgrade reseal is broker-only: refuse here, never pure-JS AES.
    expect(await rewrapWithKeyring(ring(), purpose, AAD, oldFree.ciphertext, oldFree.iv))
      .toBeNull();
    // Gate off: rewrap of a pre-s1 row is a verified no-op.
    const off = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    expect(await rewrapWithKeyring(off, purpose, AAD, oldFree.ciphertext, oldFree.iv))
      .toEqual({ ciphertext: oldFree.ciphertext, iv: oldFree.iv, kid: "v2" });
    // Context pre-s1 (ctx-v1 AAD, framed padme plaintext): dual-open
    // on the context path only, rewrap to s1 ctx-v2.
    const lp = (bytes: Uint8Array) => {
      const out = new Uint8Array(4 + bytes.length);
      new DataView(out.buffer).setUint32(0, bytes.length);
      out.set(bytes, 4);
      return out;
    };
    const fields = ["v1", ctx.purpose, "padme", String(ctx.schemaVer),
      ctx.table, ctx.column, ctx.rowId, ctx.subjectId];
    const aadV1 = new Uint8Array(
      [enc.encode("rout-kr2-ctx-v1"), ...fields.map((f) => lp(enc.encode(f)))]
        .reduce((n, part) => n + part.length, 0));
    let offset = 0;
    for (const part of [enc.encode("rout-kr2-ctx-v1"), ...fields.map((f) => lp(enc.encode(f)))]) {
      aadV1.set(part, offset); offset += part.length;
    }
    const framed = new Uint8Array(64);
    new DataView(framed.buffer).setUint32(0, 15);
    framed.set(enc.encode("ann@example.org"), 4);
    const digest = await crypto.subtle.digest("SHA-256", enc.encode(`rout-subscriber-aes-v1:${V1}`));
    const key = await crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aadV1 as BufferSource }, key, framed as BufferSource);
    const oldCtx = { ciphertext: `kr2.v1.${b64(new Uint8Array(ct))}`, iv: b64(iv) };
    expect(await openWithContext(ring(), ctxPurpose, ctx, oldCtx.ciphertext, oldCtx.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v1", needsRewrap: true });
    expect(await rewrapWithContext(ring(), ctxPurpose, ctx, oldCtx.ciphertext, oldCtx.iv))
      .toBeNull();
    // Cross-path stays closed in both directions under s1.
    const freeSealed = s1Free(V2, "v2", AAD, "ann@example.org");
    expect(await openWithContext(ring(), ctxPurpose, ctx,
      freeSealed.ciphertext, freeSealed.iv)).toBeNull();
  });
});
