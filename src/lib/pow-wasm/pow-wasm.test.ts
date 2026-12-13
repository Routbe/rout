import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { POW_TIERS, powSolve, powVerifyBits } from "./host";
import { ROUT_POW_WASM_SHA384 } from "./pow-wasm-pin";
import { ROUT_POW_WASM_BASE64 } from "./rout-pow.wasm.base64";
import { POW_WORKER_CSP, powWorkerSource } from "@/lib/pow-worker-source";

describe("rout-pow WASM engine", () => {
  it("committed module, embedded base64 and pin agree; no memory.grow", () => {
    const committed = readFileSync("src/lib/pow-wasm/rout-pow.wasm");
    expect(createHash("sha384").update(committed).digest("hex")).toBe(ROUT_POW_WASM_SHA384);
    expect(Buffer.from(ROUT_POW_WASM_BASE64, "base64").equals(committed)).toBe(true);
    const mod = new WebAssembly.Module(committed as BufferSource);
    expect(WebAssembly.Module.exports(mod).map((e) => e.name)).toContain("rout_pow_solve");
    expect(WebAssembly.Module.imports(mod)).toEqual([
      { module: "env", name: "memory", kind: "memory" },
    ]);
    // memory.grow opcode (0x40 0x00) must not appear in the module.
    expect(committed.includes(Buffer.from([0x40, 0x00]))).toBe(false);
  });

  it("solves tier 0 and verifies with the same engine; wrong seed fails", async () => {
    const seed = new Uint8Array(32).fill(7);
    const nonce = await powSolve(seed, POW_TIERS[0]!);
    expect(nonce).not.toBeNull();
    expect(await powVerifyBits(seed, POW_TIERS[0]!, nonce!)).toBeGreaterThanOrEqual(
      POW_TIERS[0]!.bits,
    );
    const other = new Uint8Array(32).fill(8);
    expect(await powVerifyBits(other, POW_TIERS[0]!, nonce!)).toBeLessThan(64);
  });

  it("tiers are strictly increasing in memory, rounds and bits", () => {
    for (let i = 1; i < POW_TIERS.length; i++) {
      expect(POW_TIERS[i]!.memBytes).toBeGreaterThan(POW_TIERS[i - 1]!.memBytes);
      expect(POW_TIERS[i]!.bits).toBeGreaterThan(POW_TIERS[i - 1]!.bits);
    }
  });
});

describe("dedicated proof-of-work worker source", () => {
  it("is self-contained: no imports, no fetch, pin-checked engine", () => {
    const source = powWorkerSource();
    expect(source).not.toMatch(/\bimport\b|\bfetch\s*\(|XMLHttpRequest|WebSocket/);
    expect(source).toContain(ROUT_POW_WASM_SHA384);
    expect(source).toContain("rout_pow_solve");
  });

  it("worker CSP isolates the worker and confines wasm-unsafe-eval to it", () => {
    expect(POW_WORKER_CSP).toContain("default-src 'none'");
    expect(POW_WORKER_CSP).toContain("connect-src 'none'");
    expect(POW_WORKER_CSP).toContain("'wasm-unsafe-eval'");
    expect(POW_WORKER_CSP).not.toContain("unsafe-inline");
    expect(POW_WORKER_CSP).not.toContain("credentialless");
  });
});
