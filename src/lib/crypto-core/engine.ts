/**
 * Host side of the consolidated ROUT crypto engine
 * (wasm/rout-crypto over crates/rout-crypto-core `primitives`):
 * DPoP, token mint/hash, WebAuthn-PRF KDF, RVE1 envelope, AEAD,
 * Ed25519/ML-DSA-65/P-256 signatures and hybrid PAdES-LTA run in
 * Rust/WASM. The noble TS implementations of these surfaces were
 * deleted in the same change — there is no TS fallback; if the
 * engine cannot load, operations fail closed.
 *
 * Memory discipline (owner rules H.1, I.6, F.2, same as the OPAQUE
 * engine):
 *   - module bytes are checked against the pinned SHA-384 before
 *     compiling (reproducible build, CI-rebuilt);
 *   - every operation gets its own WebAssembly.Memory with
 *     initial == maximum (64 pages; the module has no memory.grow,
 *     a bump allocator serves it from the fixed memory);
 *   - inputs are copied in, outputs copied out, and the whole
 *     linear memory is zero-filled in `finally`, success, error
 *     and trap alike;
 *   - entropy is host-supplied per call (crypto.getRandomValues);
 *     the module imports no RNG.
 *
 * Compilation is synchronous so the existing synchronous call
 * surfaces (envelope seal/open in the crypto worker, DPoP verify
 * on the server, PRF derivation) keep their signatures. Sync
 * compile of a >4 KiB module is allowed in workers and Node; this
 * module must never be imported on the browser main thread
 * (CSP has no wasm-unsafe-eval there and Chrome caps sync compile).
 * Callers: crypto worker, server-only handlers, tests.
 */
import { sha384 } from "@noble/hashes/sha2.js";
import { ROUT_CRYPTO_WASM_SHA384 } from "./wasm-pin";
import { ROUT_CRYPTO_WASM_BASE64 } from "./wasm/rout-crypto.wasm.base64";

export class CryptoEngineError extends Error {
  constructor(
    readonly code: "crypto_engine_unavailable" | "crypto_engine_integrity" | "crypto_invalid_input",
    readonly engineCode?: number,
    readonly detail?: string,
  ) {
    super(detail ?? code);
    this.name = "CryptoEngineError";
  }
}

/** ABI 1 = framed rout_crypto_call (see wasm/rout-crypto/src/lib.rs). */
export const ENGINE_ABI = 1;
const PAGES = 64; // 4 MiB, initial == maximum
const SCRATCH = 1024 * 1024;

type Exports = {
  rout_crypto_abi_version(): number;
  rout_crypto_heap_base(): number;
  rout_crypto_scratch(): number;
  rout_crypto_call(
    op: number,
    inPtr: number,
    inLen: number,
    outPtr: number,
    outCap: number,
    outLenPtr: number,
  ): number;
};

let compiled: WebAssembly.Module | null = null;
const live = new Set<WebAssembly.Memory>();
let lastMemory: WebAssembly.Memory | null = null;

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function decodeBase64(text: string): Uint8Array {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

/** Verifies the pinned SHA-384, then compiles once per context. */
export function engineModule(): WebAssembly.Module {
  if (!compiled) {
    if (typeof WebAssembly === "undefined")
      throw new CryptoEngineError("crypto_engine_unavailable");
    const bytes = decodeBase64(ROUT_CRYPTO_WASM_BASE64);
    if (hexOf(sha384(bytes)) !== ROUT_CRYPTO_WASM_SHA384) {
      throw new CryptoEngineError("crypto_engine_integrity");
    }
    try {
      compiled = new WebAssembly.Module(bytes as BufferSource);
    } catch {
      throw new CryptoEngineError("crypto_engine_unavailable");
    }
  }
  return compiled;
}

/** Zero-fills every engine memory still alive (worker teardown / lock). */
export function wipeCryptoEngineMemory(): number {
  let n = 0;
  for (const memory of live) {
    new Uint8Array(memory.buffer).fill(0);
    n++;
  }
  return n;
}

/** Test hook: the memory of the last finished operation must read as zeros. */
export function lastCryptoEngineMemoryForTest(): Uint8Array | null {
  return lastMemory ? new Uint8Array(lastMemory.buffer) : null;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export type EngineField = Uint8Array | string;

function frame(fields: readonly EngineField[]): Uint8Array {
  const parts = fields.map((f) => (typeof f === "string" ? enc.encode(f) : f));
  const total = parts.reduce((n, p) => n + 4 + p.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let at = 0;
  for (const part of parts) {
    view.setUint32(at, part.length, true);
    at += 4;
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function parseFrame(bytes: Uint8Array): Uint8Array[] {
  const fields: Uint8Array[] = [];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 0;
  while (at < bytes.length) {
    if (at + 4 > bytes.length) throw new CryptoEngineError("crypto_engine_integrity");
    const len = view.getUint32(at, true);
    at += 4;
    if (at + len > bytes.length) throw new CryptoEngineError("crypto_engine_integrity");
    fields.push(bytes.slice(at, at + len));
    at += len;
  }
  return fields;
}

export type EngineResult = { code: number; fields: Uint8Array[]; message?: string };

/**
 * One engine operation. Returns the raw result code + output fields;
 * surface wrappers map codes to their domain errors. Throws only
 * CryptoEngineError for load/trap/integrity failures (fail closed,
 * no oracle detail).
 */
export function cryptoCall(op: number, fields: readonly EngineField[]): EngineResult {
  const module = engineModule();
  const memory = new WebAssembly.Memory({ initial: PAGES, maximum: PAGES });
  live.add(memory);
  lastMemory = memory;
  try {
    const instance = new WebAssembly.Instance(module, { env: { memory } });
    const ex = instance.exports as unknown as Exports;
    if (ex.rout_crypto_abi_version() !== ENGINE_ABI || ex.rout_crypto_scratch() !== SCRATCH) {
      throw new CryptoEngineError("crypto_engine_integrity");
    }
    const base = (ex.rout_crypto_heap_base() + 63) & ~63;
    const input = frame(fields);
    const outCap = SCRATCH - input.length - 4096;
    if (outCap <= 0) throw new CryptoEngineError("crypto_invalid_input");
    const inPtr = base;
    const outPtr = base + input.length + 64;
    const outLenPtr = outPtr + outCap;
    new Uint8Array(memory.buffer, inPtr, input.length).set(input);
    const code = ex.rout_crypto_call(op, inPtr, input.length, outPtr, outCap, outLenPtr);
    const outLen = new DataView(memory.buffer).getUint32(outLenPtr, true);
    if (outLen > outCap) throw new CryptoEngineError("crypto_engine_integrity");
    const outBytes = new Uint8Array(memory.buffer, outPtr, outLen).slice();
    const outFields = outLen > 0 ? parseFrame(outBytes) : [];
    return {
      code,
      fields: outFields,
      message: code !== 0 && outFields.length > 0 ? dec.decode(outFields[0]) : undefined,
    };
  } catch (e) {
    if (e instanceof CryptoEngineError) throw e;
    // Trap (unreachable) or link error: no detail, no oracle.
    throw new CryptoEngineError("crypto_engine_unavailable");
  } finally {
    new Uint8Array(memory.buffer).fill(0);
    live.delete(memory);
  }
}

/** cryptoCall that throws CryptoEngineError on any non-zero code. */
export function cryptoCallOk(op: number, fields: readonly EngineField[]): Uint8Array[] {
  const result = cryptoCall(op, fields);
  if (result.code !== 0) {
    throw new CryptoEngineError("crypto_invalid_input", result.code, result.message);
  }
  return result.fields;
}

export const textField = (bytes: Uint8Array): string => dec.decode(bytes);

export function i64Field(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, BigInt(Math.trunc(value)), true);
  return out;
}

export function readI64(bytes: Uint8Array): number {
  return Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigInt64(0, true));
}

export function u32Field(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

/** Host CSPRNG bytes for engine entropy fields; caller wipes. */
export function engineEntropy(bytes: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(bytes));
}
