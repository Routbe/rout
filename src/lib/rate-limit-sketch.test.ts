// @vitest-environment node
/**
 * Volatile Count-Min Sketch rate limits (zero-IP): limits trip, subjects
 * are independent, estimates never undercount, the daily key rotation
 * resets linkage, and nothing subject-shaped is stored.
 */
import { describe, expect, it } from "vitest";
import {
  CMS_DEPTH,
  CMS_WIDTH,
  CountMinSketch,
  sketchFixedHit,
  sketchHit,
  sketchPeek,
  subjectDigest,
} from "@/shared/platform/rate-limit-sketch.server";

const DAY = 86_400_000;
// A fixed instant safely inside one UTC day and one 60s window.
const T0 = Math.floor(Date.UTC(2026, 11, 14, 12, 0, 30) / 1000) * 1000;
const uniq = () => `test-${crypto.randomUUID()}`;

describe("count-min sketch", () => {
  it("estimate never undercounts the subject", () => {
    const sketch = new CountMinSketch();
    const digest = subjectDigest("unit", "203.0.113.7", T0);
    for (let i = 1; i <= 50; i++) expect(sketch.increment(digest)).toBe(i);
    expect(sketch.estimate(digest)).toBe(50);
    // A different subject may collide upward, never downward for itself.
    const other = subjectDigest("unit", "198.51.100.9", T0);
    expect(sketch.increment(other)).toBeGreaterThanOrEqual(1);
    expect(sketch.estimate(digest)).toBeGreaterThanOrEqual(50);
  });

  it("stores only fixed-size counters, no subject material", () => {
    const sketch = new CountMinSketch();
    sketch.increment(subjectDigest("unit", "203.0.113.7", T0));
    expect(Object.keys(sketch)).toEqual(["counters"]);
    expect(sketch.counters).toHaveLength(CMS_WIDTH * CMS_DEPTH);
    expect(JSON.stringify(sketch)).not.toContain("203.0.113.7");
  });

  it("digest rotates daily and is purpose-separated", () => {
    const today = subjectDigest("auth", "203.0.113.7", T0).toString("hex");
    const tomorrow = subjectDigest("auth", "203.0.113.7", T0 + DAY).toString("hex");
    const otherPurpose = subjectDigest("oauth-token", "203.0.113.7", T0).toString("hex");
    expect(tomorrow).not.toBe(today);
    expect(otherPurpose).not.toBe(today);
    expect(subjectDigest("auth", "203.0.113.7", T0).toString("hex")).toBe(today);
  });
});

describe("sketchHit sliding window", () => {
  it("trips after the limit and leaves other subjects alone", () => {
    const name = uniq();
    const rule = { limit: 3, windowSec: 60 };
    for (let i = 0; i < 3; i++) expect(sketchHit(name, "203.0.113.7", rule, T0).ok).toBe(true);
    const blocked = sketchHit(name, "203.0.113.7", rule, T0);
    expect(blocked.ok).toBe(false);
    expect(blocked.retryAfter).toBeGreaterThan(0);
    expect(sketchHit(name, "198.51.100.9", rule, T0).ok).toBe(true);
  });

  it("previous window still counts for its overlap, then expires", () => {
    const name = uniq();
    const rule = { limit: 2, windowSec: 60 };
    sketchHit(name, "s", rule, T0);
    sketchHit(name, "s", rule, T0);
    // 30s into the next window the previous window weighs 50%:
    // estimate 2*0.5 + 1 = 2, still allowed; one more trips.
    expect(sketchHit(name, "s", rule, T0 + 60_000).ok).toBe(true);
    expect(sketchHit(name, "s", rule, T0 + 60_000).ok).toBe(false);
    // Two windows later everything has expired.
    expect(sketchHit(name, "s", rule, T0 + 180_000).ok).toBe(true);
  });

  it("daily rotation resets counters (no cross-day linkage)", () => {
    const name = uniq();
    const rule = { limit: 1, windowSec: 3600 };
    expect(sketchHit(name, "203.0.113.7", rule, T0).ok).toBe(true);
    expect(sketchHit(name, "203.0.113.7", rule, T0).ok).toBe(false);
    expect(sketchHit(name, "203.0.113.7", rule, T0 + DAY).ok).toBe(true);
  });

  it("peek counts without incrementing", () => {
    const name = uniq();
    const rule = { limit: 100, windowSec: 600 };
    sketchHit(name, "s", rule, T0);
    sketchHit(name, "s", rule, T0);
    expect(sketchPeek(name, "s", 600, T0)).toBe(2);
    expect(sketchPeek(name, "s", 600, T0)).toBe(2);
    expect(sketchPeek(name, "never-seen", 600, T0)).toBeLessThanOrEqual(2);
  });
});

describe("sketchFixedHit", () => {
  it("fixed aligned window reopens after expiry", () => {
    const name = uniq();
    expect(sketchFixedHit(name, "k", 1, 1000, T0).ok).toBe(true);
    expect(sketchFixedHit(name, "k", 1, 1000, T0).ok).toBe(false);
    expect(sketchFixedHit(name, "k", 1, 1000, T0 + 1500).ok).toBe(true);
  });
});
