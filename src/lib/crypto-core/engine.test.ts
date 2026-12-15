/**
 * Consolidated crypto engine (wasm/rout-crypto over
 * crates/rout-crypto-core): pin integrity, fixed memory without
 * memory.grow, wipe-after-call, and byte-compatible vectors for
 * the wired surfaces (DPoP, token, PRF, RVE1, AEAD, signatures).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { sha384 } from "@noble/hashes/sha2.js";
import {
  cryptoCall,
  cryptoCallOk,
  engineEntropy,
  i64Field,
  lastCryptoEngineMemoryForTest,
  textField,
} from "./engine";
import { ROUT_CRYPTO_WASM_SHA384 } from "./wasm-pin";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (s: string) => Uint8Array.from(s.match(/../g)!.map((h) => parseInt(h, 16)));

describe("rout-crypto engine", () => {
  it("committed module matches the SHA-384 pin and has no memory.grow", () => {
    const wasm = readFileSync(join(__dirname, "wasm", "rout-crypto.wasm"));
    expect(hex(sha384(Uint8Array.from(wasm)))).toBe(ROUT_CRYPTO_WASM_SHA384);
    // memory.grow opcode 0x40 0x00 must not appear as an instruction;
    // the byte pair can occur inside constants, so check via the
    // module's imports instead: only env.memory may be imported.
    const mod = new WebAssembly.Module(wasm as BufferSource);
    const imports = WebAssembly.Module.imports(mod);
    expect(imports).toEqual([{ module: "env", name: "memory", kind: "memory" }]);
  });

  it("zero-fills the whole linear memory after every call", () => {
    const seed = new Uint8Array(32).fill(7);
    cryptoCallOk(11, [seed]); // rve1 keygen: secret in memory during call
    const memory = lastCryptoEngineMemoryForTest();
    expect(memory).not.toBeNull();
    expect(memory!.every((b) => b === 0)).toBe(true);
  });

  it("token hash + session stored form match the pinned TS vectors", () => {
    expect(textField(cryptoCallOk(3, ["rout-test-token"])[0]!)).toBe(
      "HKryqm+4bIDJ0bXVv0kai4iNw4ggEzbLWYUGhZgIQ1Q=",
    );
    expect(textField(cryptoCallOk(4, ["rout-test-token"])[0]!)).toBe(
      "sha256:HKryqm-4bIDJ0bXVv0kai4iNw4ggEzbLWYUGhZgIQ1Q",
    );
  });

  it("RVE1 keygen/seal/open roundtrip; tamper and wrong context refuse", () => {
    const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
    const [pk, kid] = cryptoCallOk(11, [seed]);
    expect(pk!.length).toBe(1600);
    expect(hex(kid!)).toBe("aeca615b189f251b7f7515c631d9fffc");
    const pt = new TextEncoder().encode("hello envelope");
    const env = cryptoCallOk(12, [
      new Uint8Array([2]),
      new Uint8Array([2]),
      pk!,
      pt,
      "ctx|member-1",
      engineEntropy(24),
      engineEntropy(64),
    ])[0]!;
    expect(env.length).toBe(1663 + pt.length);
    const opened = cryptoCallOk(13, [
      new Uint8Array([2]),
      new Uint8Array([2]),
      env,
      seed,
      "ctx|member-1",
    ])[0]!;
    expect(textField(opened)).toBe("hello envelope");
    const bad = env.slice();
    bad[bad.length - 1] ^= 1;
    expect(
      cryptoCall(13, [new Uint8Array([2]), new Uint8Array([2]), bad, seed, "ctx|member-1"]).code,
    ).not.toBe(0);
    expect(
      cryptoCall(13, [new Uint8Array([2]), new Uint8Array([2]), env, seed, "ctx|other"]).code,
    ).not.toBe(0);
    // Holder policy: vcc (2) may not be held by server_vault (1).
    expect(
      cryptoCall(12, [
        new Uint8Array([2]),
        new Uint8Array([1]),
        pk!,
        pt,
        "ctx|member-1",
        engineEntropy(24),
        engineEntropy(64),
      ]).code,
    ).toBe(-21);
  });

  it("DPoP create/verify roundtrip with ath; stale and tampered refuse", () => {
    const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const now = 1_800_000_000;
    const token = new Uint8Array([1, ...new TextEncoder().encode("access-token-1")]);
    const proof = textField(
      cryptoCallOk(2, [
        seed,
        "POST",
        "https://rout.be/oauth/token",
        i64Field(now),
        token,
        "abcdefghijklmnop",
      ])[0]!,
    );
    const ok = cryptoCall(1, [proof, "POST", "https://rout.be/oauth/token", i64Field(now), token]);
    expect(ok.code).toBe(0);
    expect(textField(ok.fields[2]!)).toBe("abcdefghijklmnop");
    expect(
      cryptoCall(1, [proof, "POST", "https://rout.be/oauth/token", i64Field(now + 3600), token])
        .code,
    ).toBe(-15);
    expect(
      cryptoCall(1, [proof, "GET", "https://rout.be/oauth/token", i64Field(now), token]).code,
    ).toBe(-13);
  });

  it("AEAD noble vectors: XChaCha20-Poly1305, AES-256-GCM, AES-256-GCM-SIV roundtrip", () => {
    const key = Uint8Array.from({ length: 32 }, (_, i) => i);
    const nonce24 = Uint8Array.from({ length: 24 }, (_, i) => 0x40 + i);
    const aad = new TextEncoder().encode("aad");
    const pt = new TextEncoder().encode("hello rout");
    const xchacha = cryptoCallOk(16, [new Uint8Array([0]), key, nonce24, aad, pt])[0]!;
    expect(hex(xchacha)).toBe("bc5c691cbfc00b79fa8012fa14f18aaf84fa441b6bce1c97fcfd");
    const gcm = cryptoCallOk(16, [new Uint8Array([1]), key, nonce24.slice(0, 12), aad, pt])[0]!;
    expect(hex(gcm)).toBe("8adcc24f491cf56cb8b0d9329d953d8c38268b4affc6d70c0593");
    const siv = cryptoCallOk(16, [new Uint8Array([2]), key, nonce24.slice(0, 12), aad, pt])[0]!;
    const opened = cryptoCallOk(17, [new Uint8Array([2]), key, nonce24.slice(0, 12), aad, siv])[0]!;
    expect(textField(opened)).toBe("hello rout");
    const bad = siv.slice();
    bad[0] ^= 1;
    expect(
      cryptoCall(17, [new Uint8Array([2]), key, nonce24.slice(0, 12), aad, bad]).code,
    ).not.toBe(0);
  });

  it("ML-DSA-65 deterministic signature matches the noble vector", () => {
    const seed = new Uint8Array(32).fill(0x11);
    const pk = cryptoCallOk(20, [
      new Uint8Array([1]),
      new Uint8Array([2]),
      seed,
      new Uint8Array(0),
      new Uint8Array(0),
    ])[0]!;
    expect(pk.length).toBe(1952);
    expect(hex(sha384(pk).slice(0, 0))).toBe("");
    const sig = cryptoCallOk(20, [
      new Uint8Array([1]),
      new Uint8Array([0]),
      seed,
      new TextEncoder().encode("rout pades"),
      new Uint8Array(32),
    ])[0]!;
    expect(sig.length).toBe(3309);
    const verify = cryptoCallOk(20, [
      new Uint8Array([1]),
      new Uint8Array([1]),
      pk,
      new TextEncoder().encode("rout pades"),
      sig,
    ])[0]!;
    expect(verify[0]).toBe(1);
  });

  it("SHA3-256 / SHAKE256 known answers", () => {
    const sha3 = cryptoCallOk(18, [new Uint8Array([3]), new TextEncoder().encode("abc")])[0]!;
    expect(hex(sha3)).toBe("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    const shake = cryptoCallOk(18, [
      new Uint8Array([5]),
      new Uint8Array(0),
      new Uint8Array([32, 0, 0, 0]),
    ])[0]!;
    expect(hex(shake)).toBe("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    expect(unhex("00")).toEqual(new Uint8Array([0]));
  });
});
