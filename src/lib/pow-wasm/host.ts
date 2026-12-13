/**
 * Host for the memory-hard proof-of-work engine (wasm/rout-pow).
 * One implementation for both sides: the dedicated auth worker solves with
 * these exact bytes and the server verifies with them, so the two can
 * never drift. Bytes are SHA-384-pinned and refused on mismatch before
 * compiling (owner rule F.2). Memory is fixed per operation
 * (initial == maximum, no memory.grow in the module) and wiped after use.
 */
import { ROUT_POW_WASM_BASE64 } from "./rout-pow.wasm.base64";
import { ROUT_POW_WASM_SHA384 } from "./pow-wasm-pin";

export interface PowTier {
  /** Scratchpad size in bytes (memory hardness). */
  memBytes: number;
  /** Data-dependent scratchpad reads per trial. */
  rounds: number;
  /** Required leading zero bits (expected trials = 2^bits). */
  bits: number;
}

/**
 * Adaptive tiers, measured on desktop Chromium/Node (mobile ~2x):
 * 0 normal: ~0.25 s solve, ~20 ms server verify (fill dominates);
 * 1 elevated (egress velocity / first failures): ~1 s solve;
 * 2 hard (repeated failed sign-ins): ~5 s solve, still prefetch-hidden
 *    behind typing, and only ever for the challenged identity/egress.
 */
export const POW_TIERS: readonly PowTier[] = [
  { memBytes: 2 * 1024 * 1024, rounds: 64, bits: 12 },
  { memBytes: 4 * 1024 * 1024, rounds: 64, bits: 14 },
  { memBytes: 8 * 1024 * 1024, rounds: 96, bits: 16 },
] as const;

export const isPowTierIndex = (v: unknown): v is 0 | 1 | 2 =>
  v === 0 || v === 1 || v === 2;

interface PowExports {
  __heap_base: WebAssembly.Global;
  rout_pow_fill(seedPtr: number, padPtr: number, memBytes: number): number;
  rout_pow_trial(
    seedPtr: number,
    padPtr: number,
    digestPtr: number,
    nonce: bigint,
    memBytes: number,
    rounds: number,
  ): number;
  rout_pow_solve(
    seedPtr: number,
    padPtr: number,
    digestPtr: number,
    start: bigint,
    count: number,
    memBytes: number,
    rounds: number,
    bits: number,
  ): bigint;
}

let compiled: Promise<WebAssembly.Module> | null = null;

async function powModule(): Promise<WebAssembly.Module> {
  if (!compiled) {
    compiled = (async () => {
      const bytes = Uint8Array.from(atob(ROUT_POW_WASM_BASE64), (c) => c.charCodeAt(0));
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-384", bytes as BufferSource));
      const hex = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
      if (hex !== ROUT_POW_WASM_SHA384) throw new Error("pow_wasm_pin_mismatch");
      return WebAssembly.compile(bytes as BufferSource);
    })();
  }
  return compiled;
}

interface PowInstance {
  exports: PowExports;
  memory: WebAssembly.Memory;
  seedPtr: number;
  padPtr: number;
  digestPtr: number;
}

async function instantiate(seed: Uint8Array, tier: PowTier): Promise<PowInstance> {
  if (seed.length !== 32) throw new Error("pow_seed_invalid");
  const module = await powModule();
  // 2 MiB covers the module stack/statics (build.sh --initial-memory);
  // the scratchpad lives above __heap_base inside the same fixed memory.
  const pages = Math.ceil((2 * 1024 * 1024 + 4096 + tier.memBytes) / 65536);
  const memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
  const instance = await WebAssembly.instantiate(module, { env: { memory } });
  const exports = instance.exports as unknown as PowExports;
  const heap = Number(exports.__heap_base.value);
  const seedPtr = heap;
  const padPtr = heap + 4096;
  const digestPtr = heap + 64;
  new Uint8Array(memory.buffer).set(seed, seedPtr);
  if (exports.rout_pow_fill(seedPtr, padPtr, tier.memBytes) !== 0) {
    throw new Error("pow_fill_failed");
  }
  return { exports, memory, seedPtr, padPtr, digestPtr };
}

function wipe(inst: PowInstance) {
  new Uint8Array(inst.memory.buffer).fill(0);
}

/** Verifies one proof: one fill + one trial. Returns the digest bit count. */
export async function powVerifyBits(
  seed: Uint8Array,
  tier: PowTier,
  nonce: bigint,
): Promise<number> {
  const inst = await instantiate(seed, tier);
  try {
    return inst.exports.rout_pow_trial(
      inst.seedPtr,
      inst.padPtr,
      inst.digestPtr,
      nonce,
      tier.memBytes,
      tier.rounds,
    );
  } finally {
    wipe(inst);
  }
}

/** Solves in chunks so a host can bound the search; null when exhausted. */
export async function powSolve(
  seed: Uint8Array,
  tier: PowTier,
  maxTrials = 4_000_000,
): Promise<bigint | null> {
  const inst = await instantiate(seed, tier);
  try {
    const chunk = 65_536;
    for (let start = 0; start < maxTrials; start += chunk) {
      const found = inst.exports.rout_pow_solve(
        inst.seedPtr,
        inst.padPtr,
        inst.digestPtr,
        BigInt(start),
        Math.min(chunk, maxTrials - start),
        tier.memBytes,
        tier.rounds,
        tier.bits,
      );
      if (found >= 0n) return found;
    }
    return null;
  } finally {
    wipe(inst);
  }
}
