/** Worker-only interval projection. No provider JSON, tokens, network or persistence. */
import { sha384 } from "@noble/hashes/sha2.js";
import { CALENDAR_WASM_BASE64, CALENDAR_WASM_SHA384 } from "./calendar-wasm-artifact";
import { fail } from "./enclave-failure";
import { shouldStop } from "./operation-control";

export const CALENDAR_DAYS = 32;
export const CALENDAR_ROWS = 1024;
export const CALENDAR_INPUT_BYTES = CALENDAR_ROWS * 16;
export const CALENDAR_MASK_BYTES = CALENDAR_DAYS * 12;
export const CALENDAR_WINDOW_MS = CALENDAR_DAYS * 86_400_000;
const OUTPUT = CALENDAR_INPUT_BYTES;
let compiled: Promise<WebAssembly.Module> | null = null;
let lastMemory: WebAssembly.Memory | null = null;

/** Test hook, matching the existing engines: never exposes keys or provider content. */
export function lastCalendarMemoryForTest(): Uint8Array | null {
  return lastMemory ? new Uint8Array(lastMemory.buffer) : null;
}

export async function verifiedCalendarModule(bytes: Uint8Array): Promise<WebAssembly.Module> {
  const hash = Array.from(sha384(bytes), b => b.toString(16).padStart(2, "0")).join("");
  if (hash !== CALENDAR_WASM_SHA384) return fail("enclave_unavailable");
  try { return await WebAssembly.compile(bytes as BufferSource); }
  catch { return fail("enclave_unavailable"); }
}

function engine(): Promise<WebAssembly.Module> {
  if (!compiled) {
    const raw = atob(CALENDAR_WASM_BASE64);
    const bytes = Uint8Array.from(raw, c => c.charCodeAt(0));
    compiled = verifiedCalendarModule(bytes);
    compiled.catch(() => { compiled = null; });
  }
  return compiled;
}

/**
 * Consumes a fixed padded buffer of 1024 little-endian (i64 start, i64 end)
 * millisecond offsets from UTC midnight, clipped to the 32-day window.
 * All-zero rows are padding. Any partially overlapping slot is blocked.
 * `complete` must represent ALL selected calendars/pages successfully fetched;
 * it is not a cryptographic proof of provider completeness.
 * Output is an external-calendar constraint, NOT working-hours availability.
 */
export async function projectCalendar(input: {
  intervals: Uint8Array; windowStartMs: number; complete: boolean;
}): Promise<{ windowStartMs: number; freeMask: Uint8Array }> {
  let memory: WebAssembly.Memory | null = null;
  try {
    const { intervals, windowStartMs, complete } = input;
    if (!(intervals instanceof Uint8Array) || !(intervals.buffer instanceof ArrayBuffer) ||
        intervals.byteLength !== CALENDAR_INPUT_BYTES || complete !== true ||
        !Number.isSafeInteger(windowStartMs) || windowStartMs < 0 ||
        windowStartMs > 8_640_000_000_000_000 - CALENDAR_WINDOW_MS || windowStartMs % 86_400_000 !== 0) {
      return fail("invalid_input");
    }
    const rows = new DataView(intervals.buffer, intervals.byteOffset, intervals.byteLength);
    for (let row = 0; row < CALENDAR_ROWS; row++) {
      const start = rows.getBigInt64(row * 16, true);
      const end = rows.getBigInt64(row * 16 + 8, true);
      if ((start !== 0n || end !== 0n) && (start < 0n || end <= start || end > BigInt(CALENDAR_WINDOW_MS))) {
        return fail("invalid_input");
      }
    }
    if (shouldStop()) return fail("aborted");
    const module = await engine();
    if (shouldStop()) return fail("aborted");
    memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
    lastMemory = memory;
    const instance = await WebAssembly.instantiate(module, { env: { memory } });
    const ex = instance.exports as { abi: () => number; project: () => void };
    if (ex.abi() !== 1) return fail("enclave_unavailable");
    new Uint8Array(memory.buffer, 0, CALENDAR_INPUT_BYTES).set(intervals);
    ex.project();
    if (shouldStop()) return fail("aborted");
    return { windowStartMs, freeMask: new Uint8Array(memory.buffer, OUTPUT, CALENDAR_MASK_BYTES).slice() };
  } finally {
    if (memory) new Uint8Array(memory.buffer).fill(0);
    if (input?.intervals instanceof Uint8Array) input.intervals.fill(0);
  }
}