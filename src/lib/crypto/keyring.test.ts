import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  keyringSealingEnabled,
  kr2ContextAad,
  kr2FreeFormAad,
  KR2_S1_REQUIRES_RUST_KEY_BROKER,
  kr2S1SealDeterministicConformanceOnly,
  openWithContext,
  openWithKeyring,
  padmeLength,
  blindIndexWithKeyring,
  pepperedHashCandidates,
  readKeyring,
  rewrapWithContext,
  rewrapWithKeyring,
  sealWithContext,
  sealWithKeyring,
  type Keyring,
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
 * Construct s1 values via the conformance-only deterministic core
 * with synthetic material (golden-vector shape). Production
 * seal/open route through the Rust broker; without a broker they
 * throw, which is what most tests below assert. Real broker
 * seal/open/tamper/swap proof: PR #347 kr2-ts-e2e against the
 * compiled broker over a live Unix socket.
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

/**
 * Protocol test double for broker dispatch integration (canned
 * responses, request capture). Client framing itself is pinned in
 * keyring-broker.test.ts; broker crypto in #347 e2e.
 */
let server: Server | null = null;
let dir: string | null = null;
const openSockets = new Set<Socket>();
afterEach(async () => {
  for (const socket of openSockets) socket.destroy();
  openSockets.clear();
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
  server = null;
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = null;
});

async function brokerRing(
  handler: (opcode: number, fields: Uint8Array[]) => { status: number; fields: Uint8Array[] },
  env: Record<string, string> = { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE },
): Promise<{ ring: Keyring; opcodes: number[] }> {
  dir = mkdtempSync(join(tmpdir(), "kr2-keyring-test-"));
  const socketPath = join(dir, "kr2.sock");
  const opcodes: number[] = [];
  server = createServer((socket) => {
    openSockets.add(socket);
    socket.on("close", () => openSockets.delete(socket));
    socket.on("error", () => {});
    const chunks: Uint8Array[] = [];
    let handled = false;
    socket.on("data", (chunk: Buffer) => {
      chunks.push(new Uint8Array(chunk));
      const raw = Buffer.concat(chunks);
      // Client sends one frame, no half-close: dispatch when complete.
      if (handled || raw.length < 4) return;
      if (raw.length < 4 + raw.readUInt32BE(0)) return;
      handled = true;
      const fields: Uint8Array[] = [];
      let offset = 18;
      while (offset < raw.length) {
        const len = raw.readUInt32BE(offset);
        fields.push(new Uint8Array(raw.subarray(offset + 4, offset + 4 + len)));
        offset += 4 + len;
      }
      opcodes.push(raw[9]!);
      const { status, fields: outFields } = handler(raw[9]!, fields);
      const payload = Buffer.concat(outFields.map((f) => {
        const head = Buffer.alloc(4);
        head.writeUInt32BE(f.length);
        return Buffer.concat([head, f]);
      }));
      const head = Buffer.alloc(5);
      head.writeUInt32BE(1 + payload.length, 0);
      head[4] = status;
      socket.end(Buffer.concat([head, payload]));
    });
  });
  await new Promise<void>((resolve) => server!.listen(socketPath, resolve));
  const ring = readKeyring("FOO_KEY", {
    ...env,
    ROUT_KEY_BROKER_KR2_SOCKET: socketPath,
    ROUT_KEY_BROKER_EPOCH: "1",
  })!;
  return { ring, opcodes };
}

const cannedSealed = () => ({
  status: 0,
  fields: [
    enc.encode("v2"),
    enc.encode(`kr2.v2.s1.${b64(new Uint8Array(64).fill(7))}`),
    enc.encode(b64(new Uint8Array(12).fill(3))),
  ],
});

describe("keyring kid v1 -> v2", () => {
  it("reads slots: no previous = v1, previous set = current v2", () => {
    expect(readKeyring("FOO_KEY", { FOO_KEY: V1 })?.currentKid).toBe("v1");
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE });
    expect(ring?.currentKid).toBe("v2");
    expect(ring?.materials).toEqual({ v2: V2, v1: V1 });
    expect(ring?.broker).toBeNull();
    expect(readKeyring("FOO_KEY", { FOO_KEY: "short" })).toBeNull();
    expect(readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: "short" })).toBeNull();
    expect(readKeyring("FOO_KEY", {})).toBeNull();
  });

  it("broker-only ring carries no material and no guessed kid", () => {
    const ring = readKeyring("FOO_KEY", {
      ...GATE,
      ROUT_KEY_BROKER_KR2_SOCKET: "/run/rout-key-broker/kr2.sock",
      ROUT_KEY_BROKER_EPOCH: "4",
    });
    expect(ring?.currentKid).toBeNull();
    expect(ring?.materials).toEqual({});
    expect(ring?.broker).toEqual({
      socketPath: "/run/rout-key-broker/kr2.sock", epoch: 4, timeoutMs: 2000,
    });
    // Partial broker config and broker-without-gate throw, never
    // silently fall back to an in-process path.
    expect(() => readKeyring("FOO_KEY", {
      ...GATE, ROUT_KEY_BROKER_KR2_SOCKET: "/run/x.sock",
    })).toThrow();
    expect(() => readKeyring("FOO_KEY", {
      FOO_KEY: V1,
      ROUT_KEY_BROKER_KR2_SOCKET: "/run/x.sock",
      ROUT_KEY_BROKER_EPOCH: "1",
    })).toThrow("kr2_broker_configured_but_sealing_gate_off");
    // Dangling _PREVIOUS without current is not a mode.
    expect(readKeyring("FOO_KEY", {
      ...GATE, FOO_KEY_PREVIOUS: V1,
      ROUT_KEY_BROKER_KR2_SOCKET: "/run/x.sock",
      ROUT_KEY_BROKER_EPOCH: "1",
    })).toBeNull();
  });

  it("s1 seal AND open throw without a broker: Rust-only, no JS fallback", async () => {
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    await expect(sealWithKeyring(ring, purpose, AAD, "ann@example.org"))
      .rejects.toThrow(KR2_S1_REQUIRES_RUST_KEY_BROKER);
    const sealed = s1Free(V2, "v2", AAD, "ann@example.org");
    await expect(openWithKeyring(ring, purpose, AAD, sealed.ciphertext, sealed.iv))
      .rejects.toThrow(KR2_S1_REQUIRES_RUST_KEY_BROKER);
    // Even gate-off (rollback read) s1 open needs the broker: the
    // pure-JS decrypt path is gone, not gated.
    const off = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    await expect(openWithKeyring(off, purpose, AAD, sealed.ciphertext, sealed.iv))
      .rejects.toThrow(KR2_S1_REQUIRES_RUST_KEY_BROKER);
    // Malformed/unknown-kid values are still null, not throws:
    // they never reach the broker.
    expect(await openWithKeyring(
      ring, purpose, AAD, sealed.ciphertext.replace("kr2.v2.", "kr2.v9."), sealed.iv,
    )).toBeNull();
    expect(await openWithKeyring(ring, purpose, AAD, `${sealed.ciphertext}=`, sealed.iv))
      .toBeNull();
  });

  it("seal/open/rewrap dispatch to the broker when configured", async () => {
    const { ring, opcodes } = await brokerRing((opcode) => {
      if (opcode === 0x11) return cannedSealed(); // seal free-form
      if (opcode === 0x12) { // open free-form: current, no rewrap
        return {
          status: 0,
          fields: [enc.encode("v2"), enc.encode("ann@example.org"), new Uint8Array([0])],
        };
      }
      return { status: 3, fields: [] };
    });
    const sealed = await sealWithKeyring(ring, purpose, AAD, "ann@example.org");
    expect(sealed.kid).toBe("v2");
    expect(sealed.ciphertext.startsWith("kr2.v2.s1.")).toBe(true);
    expect(await openWithKeyring(ring, purpose, AAD, sealed.ciphertext, sealed.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v2", needsRewrap: false });
    // Current s1 rewrap is a verified no-op (open only, no reseal).
    expect(await rewrapWithKeyring(ring, purpose, AAD, sealed.ciphertext, sealed.iv))
      .toEqual(sealed);
    expect(opcodes).toEqual([0x11, 0x12, 0x12]);
  });

  it("legacy untagged rows open; rewrap reseals via broker or refuses", async () => {
    const legacy = await legacySeal("ann@example.org");
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    expect(await openWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v1", needsRewrap: true });
    // No broker: reseal refuses (null), never pure-JS AES.
    expect(await rewrapWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv)).toBeNull();
    // With broker: legacy open (env material, migration window)
    // then broker reseal to s1.
    const { ring: brokered, opcodes } = await brokerRing(() => cannedSealed());
    const rewrapped = await rewrapWithKeyring(brokered, purpose, AAD, legacy.ciphertext, legacy.iv);
    expect(rewrapped?.ciphertext.startsWith("kr2.v2.s1.")).toBe(true);
    expect(opcodes).toEqual([0x11]);
    // Wrong previous material cannot open or rewrap legacy rows.
    const wrong = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: "w".repeat(48), ...GATE })!;
    expect(await rewrapWithKeyring(wrong, purpose, AAD, legacy.ciphertext, legacy.iv)).toBeNull();
  });

  it("pepper candidates: broker op when configured, hard fail without broker in any gate state", async () => {
    // Gate on + env material + no broker: broken activation
    // shape, throws instead of an env-pepper HMAC in V8.
    const noBroker = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1, ...GATE })!;
    await expect(pepperedHashCandidates(noBroker, "rout-subscriber-hash", "ann@example.org"))
      .rejects.toThrow("kr2_pepper_requires_rust_key_broker");
    // Gate OFF + env material + no broker: still throws. There is
    // no runtime env-HMAC rollback path; rollback is deploy-level
    // (previous generation), never a gate flip.
    const gateOff = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    await expect(pepperedHashCandidates(gateOff, "rout-subscriber-hash", "ann@example.org"))
      .rejects.toThrow("kr2_pepper_requires_rust_key_broker");
    await expect(blindIndexWithKeyring(gateOff, "rout-subscriber-blind", "ann@example.org"))
      .rejects.toThrow("kr2_blind_index_requires_rust_key_broker");
    await expect(blindIndexWithKeyring(noBroker, "rout-subscriber-blind", "ann@example.org"))
      .rejects.toThrow("kr2_blind_index_requires_rust_key_broker");
    // Broker configured: typed ops on the convention slots,
    // current kid first, previous still lookup-able. The fake
    // returns canned hashes; byte-identical HMAC vs the legacy
    // construction is proven against the compiled Rust broker
    // in kr2-ts-e2e (PR #347).
    const hashV2 = new Uint8Array(32).fill(0x22);
    const hashV1 = new Uint8Array(32).fill(0x11);
    const seen: { opcode: number; fields: string[] }[] = [];
    const { ring, opcodes } = await brokerRing((opcode, fields) => {
      seen.push({ opcode, fields: fields.map((f) => new TextDecoder().decode(f)) });
      if (opcode === 0x16) {
        return { status: 0, fields: [enc.encode("v2"), hashV2, enc.encode("v1"), hashV1] };
      }
      return { status: 0, fields: [enc.encode("v2"), hashV2] };
    });
    const candidates = await pepperedHashCandidates(ring, "rout-subscriber-hash", "ann@example.org");
    expect(candidates.map((c) => c.kid)).toEqual(["v2", "v1"]);
    expect(candidates[0]!.hash).toBe("22".repeat(32));
    expect(candidates[1]!.hash).toBe("11".repeat(32));
    const blind = await blindIndexWithKeyring(ring, "rout-subscriber-blind", "ann@example.org");
    expect(blind).toEqual({ kid: "v2", indexHex: "22".repeat(32) });
    expect(opcodes).toEqual([0x16, 0x15]);
    expect(seen[0]!.fields).toEqual(["FOO_KEY_PEPPER", "rout-subscriber-hash", "ann@example.org"]);
    expect(seen[1]!.fields).toEqual(["FOO_KEY_BLIND", "rout-subscriber-blind", "ann@example.org"]);
    // Broker-only ring with an unreachable socket: throws, never
    // falls back to env material or an empty candidate list.
    const brokerOnly = readKeyring("FOO_KEY", {
      ...GATE,
      ROUT_KEY_BROKER_KR2_SOCKET: "/nonexistent/kr2.sock",
      ROUT_KEY_BROKER_EPOCH: "1",
    })!;
    await expect(pepperedHashCandidates(brokerOnly, "rout-subscriber-hash", "ann@example.org"))
      .rejects.toThrow("kr2_broker_unreachable");
    await expect(blindIndexWithKeyring(brokerOnly, "rout-subscriber-blind", "ann@example.org"))
      .rejects.toThrow("kr2_broker_unreachable");
  });

  it("gate off: legacy seal + rewrap unchanged; pepper still broker-only (no env-HMAC rollback)", async () => {
    expect(keyringSealingEnabled({})).toBe(false);
    expect(keyringSealingEnabled({ ROUT_KEYRING_KR2_SEALING: "true" })).toBe(false);
    expect(keyringSealingEnabled({ ROUT_KEYRING_KR2_SEALING: "1" })).toBe(true);
    const ring = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    expect(ring.sealingEnabled).toBe(false);
    const sealed = await sealWithKeyring(ring, purpose, AAD, "ann@example.org");
    expect(sealed.ciphertext.startsWith("kr2.")).toBe(false);
    expect(sealed.kid).toBe("v1");
    const rollback = readKeyring("FOO_KEY", { FOO_KEY: V1 })!;
    expect((await openWithKeyring(rollback, purpose, AAD, sealed.ciphertext, sealed.iv))?.plaintext)
      .toBe("ann@example.org");
    const legacy = await legacySeal("ann@example.org");
    expect(await rewrapWithKeyring(ring, purpose, AAD, legacy.ciphertext, legacy.iv))
      .toEqual({ ciphertext: legacy.ciphertext, iv: legacy.iv, kid: "v1" });
    const wrong = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: "w".repeat(48) })!;
    expect(await rewrapWithKeyring(wrong, purpose, AAD, legacy.ciphertext, legacy.iv)).toBeNull();
    // Pepper has no gate-off legacy path: env material present,
    // gate off, no broker -> hard throw, never a v1 env hash.
    await expect(pepperedHashCandidates(ring, "rout-subscriber-hash", "ann@example.org"))
      .rejects.toThrow("kr2_pepper_requires_rust_key_broker");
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

  it("context AAD binds every field; seal/open throw without broker", async () => {
    const base = kr2ContextAad("v2", ctxPurpose, ctx);
    const swaps: KeyringContext[] = [
      { ...ctx, schemaVer: 2 },
      { ...ctx, table: "members" },
      { ...ctx, column: "name_enc" },
      { ...ctx, rowId: "row-2" },
      { ...ctx, subjectId: "owner-b" },
    ];
    for (const swapped of swaps) {
      expect(kr2ContextAad("v2", ctxPurpose, swapped)).not.toEqual(base);
    }
    // Field-boundary ambiguity: length prefixes keep "ab"+"c" != "a"+"bc".
    expect(kr2ContextAad("v2", ctxPurpose, { ...ctx, table: "ab", column: "c" }))
      .not.toEqual(kr2ContextAad("v2", ctxPurpose, { ...ctx, table: "a", column: "bc" }));
    // Padding mode is bound in the AAD.
    expect(kr2ContextAad("v2", fixedPurpose, ctx)).not.toEqual(base);
    // Valid seal/open requests without a broker throw (Rust-only);
    // the AEAD swap/tamper negatives themselves run against the
    // real broker in #347 e2e and the Rust kr2 unit tests.
    await expect(sealWithContext(ring(), ctxPurpose, ctx, "ann@example.org"))
      .rejects.toThrow(KR2_S1_REQUIRES_RUST_KEY_BROKER);
    const sealed = s1Ctx(V2, "v2", ctxPurpose, ctx, "ann@example.org");
    await expect(openWithContext(ring(), ctxPurpose, ctx, sealed.ciphertext, sealed.iv))
      .rejects.toThrow(KR2_S1_REQUIRES_RUST_KEY_BROKER);
    // Purpose must match the derivation label (invalid context: null).
    expect(await sealWithContext(ring(), ctxPurpose, { ...ctx, purpose: "other" }, "x")).toBeNull();
    expect(await openWithContext(ring(), ctxPurpose,
      { ...ctx, purpose: "other" }, sealed.ciphertext, sealed.iv)).toBeNull();
    // Cross-path shape: free-form open of a context seal still
    // needs the broker (throws), never a JS decrypt attempt.
    await expect(openWithKeyring(ring(), purpose, AAD, sealed.ciphertext, sealed.iv))
      .rejects.toThrow(KR2_S1_REQUIRES_RUST_KEY_BROKER);
  });

  it("context seal/open/rewrap dispatch to the broker when configured", async () => {
    const { ring: brokered, opcodes } = await brokerRing((opcode) => {
      if (opcode === 0x13) return cannedSealed();
      if (opcode === 0x14) {
        return {
          status: 0,
          fields: [enc.encode("v1"), enc.encode("ann@example.org"), new Uint8Array([1])],
        };
      }
      return { status: 3, fields: [] };
    });
    const sealed = await sealWithContext(brokered, ctxPurpose, ctx, "ann@example.org");
    expect(sealed?.ciphertext.startsWith("kr2.v2.s1.")).toBe(true);
    // v1 row needing rewrap: open via broker, reseal via broker.
    const old = s1Ctx(V1, "v1", ctxPurpose, ctx, "ann@example.org");
    const rewrapped = await rewrapWithContext(brokered, ctxPurpose, ctx, old.ciphertext, old.iv);
    expect(rewrapped?.kid).toBe("v2");
    expect(opcodes).toEqual([0x13, 0x14, 0x13]);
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
    // Above the largest fixed bucket: refuse, never grow silently.
    expect(await sealWithContext(ring(), fixedPurpose, ctx, "x".repeat(70_000))).toBeNull();
    const bogus = { label: "rout-subscriber-aes", padding: "bogus" as "padme" };
    expect(await sealWithContext(ring(), bogus, ctx, "x")).toBeNull();
  });

  it("PADME hides exact length within a bucket; fixed buckets are exact", () => {
    expect(padmeLength(100)).toBe(104);
    expect(padmeLength(1000)).toBe(1024);
    const ctLength = (s: { ciphertext: string }) => atob(s.ciphertext.split(".")[3]!).length;
    const a = s1Ctx(V2, "v2", ctxPurpose, ctx, "a".repeat(40));
    const b = s1Ctx(V2, "v2", ctxPurpose, ctx, "b".repeat(55));
    expect(ctLength(a)).toBe(64 + 16 + 32);
    expect(ctLength(b)).toBe(ctLength(a));
    const fixed = s1Ctx(V2, "v2", fixedPurpose, ctx, "ann@example.org");
    expect(ctLength(fixed)).toBe(256 + 16 + 32);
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

  it("reproduces the golden vectors byte-exact (seal direction)", async () => {
    // Generated by an independent Python implementation; open
    // direction is proven in Rust (kr2.rs golden test) and through
    // the broker RPC in #347 e2e -- TS has no s1 open path anymore.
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
      // Public open without a broker throws for every vector shape.
      const open = v["kind"] === "context"
        ? openWithContext(ring(), { label, padding: v["padding"] as "padme" | "fixed" },
            v["context"] as KeyringContext, sealed.ciphertext, sealed.iv)
        : openWithKeyring(ring(), { label }, v["aad"] as string, sealed.ciphertext, sealed.iv);
      await expect(open).rejects.toThrow(KR2_S1_REQUIRES_RUST_KEY_BROKER);
    }
  });

  it("nonce misuse leaks only tuple equality, never keystream XOR", () => {
    const nonce = new Uint8Array(12).fill(9);
    const seal = (aad: string, plaintext: string) => kr2S1SealDeterministicConformanceOnly({
      material: V2, kid: "v2", purposeLabel: purpose.label,
      aad: kr2FreeFormAad("v2", purpose.label, aad), nonce, plaintext: enc.encode(plaintext),
    });
    const a = seal(AAD, "ann@example.org");
    const b = seal(AAD, "bob@example.org");
    const bodyA = bodyOf(a.ciphertext), bodyB = bodyOf(b.ciphertext);
    const ptXor = enc.encode("ann@example.org").map((x, i) => x ^ enc.encode("bob@example.org")[i]!);
    expect(bodyA.subarray(0, 15).map((x, i) => x ^ bodyB[i]!)).not.toEqual(ptXor);
    // Identical tuple is deterministic: equality is the only leak
    // (MRAE bound). Production nonces are broker CSPRNG draws.
    expect(seal(AAD, "ann@example.org")).toEqual(a);
    expect(seal("subscriber:owner-b:root", "ann@example.org").ciphertext).not.toBe(a.ciphertext);
  });

  it("free-form AAD is length-prefixed: no label/AAD boundary confusion", () => {
    expect(kr2FreeFormAad("v2", "rout-x", "v2:evil"))
      .not.toEqual(kr2FreeFormAad("v2", "rout-x:v2", "evil"));
  });

  it("pre-s1 kr2 seals dual-open; rewrap upgrade needs the broker", async () => {
    const craftOld = async (kid: "v1" | "v2", material: string, aad: string, plaintext: Uint8Array) => {
      const digest = await crypto.subtle.digest(
        "SHA-256", enc.encode(`rout-subscriber-aes-${kid}:${material}`));
      const key = await crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, plaintext as BufferSource);
      return { ciphertext: `kr2.${kid}.${b64(new Uint8Array(ct))}`, iv: b64(iv) };
    };
    const oldFree = await craftOld("v2", V2, `rout-subscriber-aes:v2:${AAD}`, enc.encode("ann@example.org"));
    expect(await openWithKeyring(ring(), purpose, AAD, oldFree.ciphertext, oldFree.iv))
      .toEqual({ plaintext: "ann@example.org", kid: "v2", needsRewrap: true });
    expect(await rewrapWithKeyring(ring(), purpose, AAD, oldFree.ciphertext, oldFree.iv))
      .toBeNull();
    const off = readKeyring("FOO_KEY", { FOO_KEY: V2, FOO_KEY_PREVIOUS: V1 })!;
    expect(await rewrapWithKeyring(off, purpose, AAD, oldFree.ciphertext, oldFree.iv))
      .toEqual({ ciphertext: oldFree.ciphertext, iv: oldFree.iv, kid: "v2" });
    // Context pre-s1 (ctx-v1 AAD, framed padme plaintext).
    const lp = (bytes: Uint8Array) => {
      const out = new Uint8Array(4 + bytes.length);
      new DataView(out.buffer).setUint32(0, bytes.length);
      out.set(bytes, 4);
      return out;
    };
    const fields = ["v1", ctx.purpose, "padme", String(ctx.schemaVer),
      ctx.table, ctx.column, ctx.rowId, ctx.subjectId];
    const aadParts = [enc.encode("rout-kr2-ctx-v1"), ...fields.map((f) => lp(enc.encode(f)))];
    const aadV1 = new Uint8Array(aadParts.reduce((n, part) => n + part.length, 0));
    let offset = 0;
    for (const part of aadParts) {
      aadV1.set(part, offset);
      offset += part.length;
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
  });
});
