// @vitest-environment node
import "fake-indexeddb/auto";
import { describe, expect, it, vi } from "vitest";
import fc from "fast-check";
import { paint } from "@/lib/booking-engine/bitmap";
import { runEnclaveOp } from "./enclave-core";
import { CALENDAR_WASM_BASE64 } from "./calendar-wasm-artifact";
import {
  CALENDAR_INPUT_BYTES, CALENDAR_MASK_BYTES, CALENDAR_WINDOW_MS,
  lastCalendarMemoryForTest, projectCalendar, verifiedCalendarModule,
} from "./calendar-bitmap";

const DAY = 86_400_000;
const SLOT = 900_000;
const BASE = Date.UTC(2026, 11, 5);
function padded(rows: readonly (readonly [number, number])[]): Uint8Array {
  const bytes = new Uint8Array(CALENDAR_INPUT_BYTES);
  const view = new DataView(bytes.buffer);
  rows.forEach(([start, end], row) => {
    view.setBigInt64(row * 16, BigInt(start), true);
    view.setBigInt64(row * 16 + 8, BigInt(end), true);
  });
  return bytes;
}
const bits = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(2).padStart(8, "0")).join("");
const project = (rows: readonly (readonly [number, number])[]) =>
  projectCalendar({ intervals: padded(rows), windowStartMs: BASE, complete: true });
function assertWiped() {
  const memory = lastCalendarMemoryForTest();
  expect(memory?.byteLength).toBe(65_536);
  expect(memory?.every(b => b === 0)).toBe(true);
}

describe("bounded worker calendar projection", () => {
  it("keeps SQL polarity: 1 is free, always 32 UTC days / 384 bytes", async () => {
    const out = await project([]);
    expect(out.windowStartMs).toBe(BASE);
    expect(out.freeMask).toHaveLength(384);
    expect(out.freeMask.every(b => b === 255)).toBe(true);
    assertWiped();
  });

  it("rounds partial busy intervals outwards, with exclusive end", async () => {
    const out = await project([[SLOT - 1, SLOT + 1], [3 * SLOT, 4 * SLOT]]);
    expect(bits(out.freeMask).slice(0, 6)).toBe("001011");
  });

  it("blocks across UTC midnight and the final window millisecond", async () => {
    const out = await project([[DAY - 1, DAY + 1], [CALENDAR_WINDOW_MS - 1, CALENDAR_WINDOW_MS]]);
    const b = bits(out.freeMask);
    expect(b.slice(94, 98)).toBe("1001");
    expect(b.slice(-2)).toBe("10");
  });

  it("never frees occupied slots when intervals overlap or repeat", async () => {
    const a = await project([[0, SLOT * 2]]);
    const b = await project([[0, SLOT * 2], [SLOT, SLOT * 3], [0, SLOT * 2]]);
    expect(bits(a.freeMask).slice(0, 4)).toBe("0011");
    expect(bits(b.freeMask).slice(0, 4)).toBe("0001");
  });

  it("accepts the full bounded input without dropping the last interval", async () => {
    const rows: [number, number][] = Array.from({ length: 1024 }, (_, i) =>
      i === 1023 ? [CALENDAR_WINDOW_MS - 1, CALENDAR_WINDOW_MS] : [0, 1]);
    expect(bits((await project(rows)).freeMask).at(-1)).toBe("0");
  });

  it("refuses incomplete fetches rather than publishing free slots", async () => {
    const intervals = padded([[0, SLOT]]);
    await expect(projectCalendar({ intervals, windowStartMs: BASE, complete: false }))
      .rejects.toMatchObject({ code: "invalid_input" });
    expect(intervals.every(b => b === 0)).toBe(true);
  });

  it("refuses malformed, reversed, unclipped and oversized input; wipes it", async () => {
    for (const intervals of [padded([[-1, 1]]), padded([[2, 1]]), padded([[1, 1]]),
      padded([[0, CALENDAR_WINDOW_MS + 1]]), new Uint8Array(CALENDAR_INPUT_BYTES + 16).fill(9)]) {
      await expect(projectCalendar({ intervals, windowStartMs: BASE, complete: true }))
        .rejects.toMatchObject({ code: "invalid_input" });
      expect(intervals.every(b => b === 0)).toBe(true);
    }
  });

  it("rejects non-UTC-midnight or unsafe window origins", async () => {
    for (const windowStartMs of [BASE + 1, -DAY, NaN, Infinity, Number.MAX_SAFE_INTEGER]) {
      await expect(projectCalendar({ intervals: padded([]), windowStartMs, complete: true }))
        .rejects.toMatchObject({ code: "invalid_input" });
    }
  });

  it("rejects tampered Wasm before instantiation", async () => {
    const bytes = Uint8Array.from(Buffer.from(CALENDAR_WASM_BASE64, "base64"));
    bytes[bytes.length - 1] = (bytes.at(-1) ?? 0) ^ 1;
    await expect(verifiedCalendarModule(bytes)).rejects.toMatchObject({ code: "enclave_unavailable" });
  });

  it("imports only one fixed page and cannot grow the arena", async () => {
    const module = await verifiedCalendarModule(Uint8Array.from(Buffer.from(CALENDAR_WASM_BASE64, "base64")));
    expect(WebAssembly.Module.imports(module)).toEqual([{ module: "env", name: "memory", kind: "memory" }]);
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
    await WebAssembly.instantiate(module, { env: { memory } });
    expect(() => memory.grow(1)).toThrow();
  });

  it("wipes the entire arena and input even when instantiation fails", async () => {
    await project([]);
    const spy = vi.spyOn(WebAssembly, "instantiate").mockRejectedValueOnce(new Error("trap"));
    const intervals = padded([[0, SLOT]]);
    try {
      await expect(projectCalendar({ intervals, windowStartMs: BASE, complete: true })).rejects.toThrow("trap");
      expect(intervals.every(b => b === 0)).toBe(true);
      assertWiped();
    } finally { spy.mockRestore(); }
  });

  it("runs through the typed worker handler and maps invalid input to a safe code", async () => {
    const intervals = padded([[0, SLOT]]);
    const result = await runEnclaveOp("calendar.project", { intervals, windowStartMs: BASE, complete: true });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.code);
    const output = result.result as { freeMask: Uint8Array };
    expect(output.freeMask).toHaveLength(CALENDAR_MASK_BYTES);
    expect(output.freeMask[0]).toBe(127);
    expect(intervals.every(b => b === 0)).toBe(true);
    expect(await runEnclaveOp("calendar.project", { intervals: padded([]), windowStartMs: BASE, complete: false }))
      .toEqual({ ok: false, code: "invalid_input" });
  });

  it("agrees with existing SQL-compatible painting across generated intervals", async () => {
    await fc.assert(fc.asyncProperty(fc.array(fc.tuple(
      fc.integer({ min: 0, max: CALENDAR_WINDOW_MS - 1 }),
      fc.integer({ min: 1, max: DAY * 2 }),
    ), { maxLength: 20 }), async pairs => {
      const rows: [number, number][] = pairs.map(([start, duration]) =>
        [start, Math.min(CALENDAR_WINDOW_MS, start + duration)]);
      const actual = bits((await project(rows)).freeMask);
      let expected = "";
      for (let day = 0; day < 32; day++) {
        const at = new Date(BASE + day * DAY);
        let free = "1".repeat(96);
        for (const [start, end] of rows) {
          free = paint(free, at, { startUtc: new Date(BASE + start), endUtc: new Date(BASE + end) }, "0");
        }
        expected += free;
      }
      expect(actual).toBe(expected);
      assertWiped();
    }), { numRuns: 50 });
  });
});