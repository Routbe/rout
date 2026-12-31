/**
 * Volatile Count-Min Sketch rate limiting (zero-IP ceiling).
 *
 * Anti-abuse state lives only in process RAM: no subject (IP, account,
 * phone, bucket string) is ever stored, in Postgres, on disk or in a log.
 * A subject is folded into sketch counters through a keyed HMAC whose key
 * rotates daily, so yesterday's counters cannot be linked to today's and
 * a memory dump of the sketch does not reveal who was counted (the
 * counters are shared by every subject that collides into a cell).
 *
 * Count-Min Sketch properties that matter here:
 * - estimate(subject) >= true count, always: a limit can trip early
 *   under heavy collision load, never late for the subject itself.
 * - Conservative update (only cells at the current minimum increment)
 *   keeps collision error far below the classic e/width bound in
 *   practice.
 * - Fixed size: width 8192 x depth 5 x 4 bytes = 160 KiB per sketch,
 *   independent of how many distinct subjects attack. There is no
 *   per-subject map to grow, leak or enumerate.
 *
 * Trade-off, stated plainly: sketches are per process. On the own-edge
 * two-node deployment each node enforces its own sketch, so the
 * effective limit is at most nodes x limit, and a restart resets the
 * counters. That is the price of never persisting abuse state; the
 * database-backed counter it replaces stored a daily keyed bucket per
 * subject in Postgres (db/64, db/0232) and is removed by db/0334.
 * Fail-closed limits keep failing closed on internal error.
 */
import { createHmac, randomBytes } from "node:crypto";
import { dayEpoch } from "@/shared/platform/privacy-keys";
import { decideSlidingLimit, windowStartMs, type RateRule } from "@/shared/lib/rate-limit-rules";

export const CMS_WIDTH = 8192;
export const CMS_DEPTH = 5;
const MAX_SKETCHES = 256;

export class CountMinSketch {
  readonly counters = new Uint32Array(CMS_WIDTH * CMS_DEPTH);

  /** Cell indices for one keyed digest, via double hashing. */
  private cells(digest: Buffer): number[] {
    const h1 = digest.readUInt32BE(0);
    // Odd stride: coprime with the power-of-two width, so rows spread.
    const h2 = digest.readUInt32BE(4) | 1;
    const out = new Array<number>(CMS_DEPTH);
    for (let row = 0; row < CMS_DEPTH; row++) {
      out[row] = row * CMS_WIDTH + ((h1 + row * h2) % CMS_WIDTH);
    }
    return out;
  }

  estimate(digest: Buffer): number {
    let min = Number.POSITIVE_INFINITY;
    for (const cell of this.cells(digest)) min = Math.min(min, this.counters[cell]!);
    return min;
  }

  /** Conservative update: increment only the cells at the minimum. */
  increment(digest: Buffer): number {
    const cells = this.cells(digest);
    let min = Number.POSITIVE_INFINITY;
    for (const cell of cells) min = Math.min(min, this.counters[cell]!);
    for (const cell of cells) {
      if (this.counters[cell] === min && min < 0xffffffff) this.counters[cell] = min + 1;
    }
    return min + 1;
  }
}

/**
 * Master key: QA_HMAC_SECRET when configured (shared across nodes so a
 * subject lands in the same cells everywhere), otherwise an ephemeral
 * per-process key that is never written anywhere. Either way the daily
 * derivation below means a leaked sketch plus a leaked master still
 * only exposes one day of cell assignments, and subjects are never
 * stored in a form that can be dictionary-attacked offline without
 * the master.
 */
let ephemeralMaster: Buffer | null = null;
function masterKey(): Buffer {
  const configured = process.env["QA_HMAC_SECRET"]?.trim();
  if (configured && configured.length >= 32) return Buffer.from(configured, "utf8");
  ephemeralMaster ??= randomBytes(32);
  return ephemeralMaster;
}

const dailyKeyCache = new Map<number, Buffer>();
function dailyKey(nowMs: number): Buffer {
  const day = dayEpoch(nowMs);
  let key = dailyKeyCache.get(day);
  if (!key) {
    key = createHmac("sha256", masterKey()).update(`rout:cms:v1:${day}`).digest();
    dailyKeyCache.clear();
    dailyKeyCache.set(day, key);
  }
  return key;
}

/** Keyed, purpose-separated, daily-rotating digest of one subject. */
export function subjectDigest(name: string, subject: string, nowMs: number): Buffer {
  return createHmac("sha256", dailyKey(nowMs)).update(`${name}\0${subject}`).digest();
}

type WindowSketches = {
  windowSec: number;
  windowStart: number;
  day: number;
  current: CountMinSketch;
  previous: CountMinSketch;
};

const registry = new Map<string, WindowSketches>();

function sketchesFor(name: string, windowSec: number, nowMs: number): WindowSketches {
  const id = `${name}\0${windowSec}`;
  const start = windowStartMs(nowMs, windowSec);
  const day = dayEpoch(nowMs);
  let entry = registry.get(id);
  if (!entry) {
    if (registry.size >= MAX_SKETCHES) {
      // Bounded memory beats perfect recall: drop the stalest sketch.
      let stalest: string | null = null;
      let stalestStart = Number.POSITIVE_INFINITY;
      for (const [key, value] of registry) {
        if (value.windowStart < stalestStart) {
          stalest = key;
          stalestStart = value.windowStart;
        }
      }
      if (stalest) registry.delete(stalest);
    }
    entry = { windowSec, windowStart: start, day, current: new CountMinSketch(), previous: new CountMinSketch() };
    registry.set(id, entry);
    return entry;
  }
  if (entry.day !== day) {
    // Daily key rotation orphans yesterday's cells by construction;
    // reset explicitly so no counter carries across the boundary.
    entry.day = day;
    entry.windowStart = start;
    entry.current = new CountMinSketch();
    entry.previous = new CountMinSketch();
  } else if (entry.windowStart !== start) {
    entry.previous =
      start - entry.windowStart === windowSec * 1000 ? entry.current : new CountMinSketch();
    entry.current = new CountMinSketch();
    entry.windowStart = start;
  }
  return entry;
}

/**
 * Sliding-window hit, same contract as the removed database counter:
 * the previous window counts for the fraction that still overlaps.
 * Estimates never undercount the subject, so `ok: false` may arrive
 * early under collision load but a subject over its limit is never
 * waved through by sketch error.
 */
export function sketchHit(
  name: string,
  subject: string,
  rule: RateRule,
  nowMs: number = Date.now(),
): { ok: boolean; retryAfter: number } {
  const entry = sketchesFor(name, rule.windowSec, nowMs);
  const digest = subjectDigest(name, subject, nowMs);
  const previous = entry.previous.estimate(digest);
  const current = entry.current.increment(digest);
  return decideSlidingLimit(previous, current, rule, nowMs);
}

/**
 * Approximate hits in the last `sinceSec` seconds without counting a
 * new one. Overcounts rather than undercounts (previous window is
 * included whole when it overlaps the lookback), which is the safe
 * direction for the two callers (PoW tier, merge-redeem failures).
 */
export function sketchPeek(name: string, subject: string, sinceSec: number, nowMs: number = Date.now()): number {
  const digest = subjectDigest(name, subject, nowMs);
  let best = 0;
  for (const [id, entry] of registry) {
    if (!id.startsWith(`${name}\0`)) continue;
    // Touch the entry so stale windows rotate before estimating.
    const fresh = sketchesFor(name, entry.windowSec, nowMs);
    const estimate =
      fresh.current.estimate(digest) + (sinceSec >= fresh.windowSec ? fresh.previous.estimate(digest) : 0);
    best = Math.max(best, estimate);
  }
  return best;
}

/**
 * Fixed-window hit for the ad-hoc per-endpoint guard
 * (rate-limit.server.ts): aligned window, current sketch only.
 */
export function sketchFixedHit(
  name: string,
  subject: string,
  limit: number,
  windowMs: number,
  nowMs: number = Date.now(),
): { ok: boolean; retryAfter: number } {
  const windowSec = Math.max(1, Math.ceil(windowMs / 1000));
  const entry = sketchesFor(name, windowSec, nowMs);
  const current = entry.current.increment(subjectDigest(name, subject, nowMs));
  if (current <= limit) return { ok: true, retryAfter: 0 };
  const end = entry.windowStart + windowSec * 1000;
  return { ok: false, retryAfter: Math.max(1, Math.ceil((end - nowMs) / 1000)) };
}

/** Test hook: number of live sketches (bounded by MAX_SKETCHES). */
export function sketchRegistrySize(): number {
  return registry.size;
}
