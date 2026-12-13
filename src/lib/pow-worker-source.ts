/**
 * Source of the dedicated first-party proof-of-work worker, served by the
 * app itself at the fixed path /workers/rout-pow.js (see
 * src/routes/workers.rout-pow[.]js.ts) with origin-isolated headers:
 * COEP require-corp, CORP same-origin, and a worker CSP of
 * `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'`
 * — the wasm-unsafe-eval exists only inside this worker, never on a
 * document, and the worker can make no network request at all.
 *
 * The memory-hard engine (wasm/rout-pow) travels embedded as base64 and is
 * SHA-384-checked against the pin before compiling, exactly like the
 * server-side host (src/lib/pow-wasm/host.ts). No third-party script,
 * iframe or service is involved; the only input is the signed challenge
 * seed the page posts in, the only output is the solved nonce.
 */
import { ROUT_POW_WASM_BASE64 } from "@/lib/pow-wasm/rout-pow.wasm.base64";
import { ROUT_POW_WASM_SHA384 } from "@/lib/pow-wasm/pow-wasm-pin";
import { POW_TIERS } from "@/lib/pow-wasm/host";

export const POW_WORKER_PATH = "/workers/rout-pow.js";

export const POW_WORKER_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'";

export function powWorkerSource(): string {
  return `"use strict";
// ROUT first-party memory-hard proof-of-work worker (rout.pow.mh.v1).
// No network, no storage, no imports: seed in, nonce out.
const WASM_BASE64 = ${JSON.stringify(ROUT_POW_WASM_BASE64)};
const WASM_SHA384 = ${JSON.stringify(ROUT_POW_WASM_SHA384)};
const TIERS = ${JSON.stringify(POW_TIERS)};
let compiled = null;
async function powModule() {
  if (!compiled) {
    compiled = (async () => {
      const bytes = Uint8Array.from(atob(WASM_BASE64), (c) => c.charCodeAt(0));
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-384", bytes));
      const hex = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
      if (hex !== WASM_SHA384) throw new Error("pow_wasm_pin_mismatch");
      return WebAssembly.compile(bytes);
    })();
  }
  return compiled;
}
self.onmessage = async (event) => {
  try {
    const { seedHex, tier: tierIndex } = event.data || {};
    const tier = TIERS[tierIndex];
    if (!tier || typeof seedHex !== "string" || !/^[0-9a-f]{64}$/.test(seedHex)) {
      throw new Error("pow_challenge_invalid");
    }
    const seed = Uint8Array.from(seedHex.match(/../g), (h) => parseInt(h, 16));
    const module = await powModule();
    const pages = Math.ceil((2 * 1024 * 1024 + 4096 + tier.memBytes) / 65536);
    const memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
    const instance = await WebAssembly.instantiate(module, { env: { memory } });
    const ex = instance.exports;
    const heap = Number(ex.__heap_base.value);
    const seedPtr = heap, padPtr = heap + 4096, digestPtr = heap + 64;
    new Uint8Array(memory.buffer).set(seed, seedPtr);
    try {
      if (ex.rout_pow_fill(seedPtr, padPtr, tier.memBytes) !== 0) throw new Error("pow_fill_failed");
      const chunk = 65536, maxTrials = 4000000;
      for (let start = 0; start < maxTrials; start += chunk) {
        const found = ex.rout_pow_solve(seedPtr, padPtr, digestPtr, BigInt(start), chunk, tier.memBytes, tier.rounds, tier.bits);
        if (found >= 0n) {
          self.postMessage({ nonce: found.toString() });
          return;
        }
      }
      throw new Error("pow_unsolved");
    } finally {
      new Uint8Array(memory.buffer).fill(0);
    }
  } catch (err) {
    self.postMessage({ error: err instanceof Error ? err.message : "pow_worker_failed" });
  }
};
`;
}
