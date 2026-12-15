import { describe, expect, it } from "vitest";
import {
  AUTH_TIMING,
  PAD_BUCKETS,
  holdToTimingClass,
  padBucketFor,
  padJsonText,
  paddedJsonResponse,
  paddedJsonText,
  shapeJsonResponse,
  timingClassMs,
  type Clock,
} from "./side-channel";

const bytes = (s: string) => new TextEncoder().encode(s).length;

describe("response padding", () => {
  it("pads every JSON body to exactly one bucket, still valid JSON", () => {
    for (const value of [{}, { ok: true }, { code: "x".repeat(600) }, { a: "é".repeat(300) }]) {
      const text = paddedJsonText(value);
      expect(PAD_BUCKETS).toContain(bytes(text));
      expect(JSON.parse(text)).toEqual(value);
    }
  });

  it("makes free/taken/invalid/error lookup answers byte-length identical", () => {
    const answers = [
      { handle: "jona", available: true, reason: null },
      { handle: "jona", available: false, reason: "taken" },
      { handle: "", available: false, reason: "invalid" },
      { handle: "jona", available: false, reason: "error" },
      { code: "unauthorized" },
      { code: "step_up_required", reason: "bound_without_proof" },
    ].map((v) => bytes(paddedJsonText(v)));
    expect(new Set(answers).size).toBe(1);
  });

  it("only reveals the bucket above the largest size, never exact length", () => {
    expect(padBucketFor(16384)).toBe(16384);
    expect(padBucketFor(16385)).toBe(32768);
    expect(bytes(padJsonText(JSON.stringify({ x: "a".repeat(20000) })))).toBe(32768);
    expect(padJsonText("not json")).toBe("not json");
  });

  it("paddedJsonResponse is no-store JSON of bucket size", async () => {
    const res = paddedJsonResponse({ ok: true }, { status: 401 });
    expect(res.status).toBe(401);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(bytes(await res.text())).toBe(512);
  });
});

describe("timing classes", () => {
  it("floors at minMs and quantises upward", () => {
    expect(timingClassMs(0)).toBe(200);
    expect(timingClassMs(199)).toBe(200);
    expect(timingClassMs(200)).toBe(200);
    expect(timingClassMs(201)).toBe(300);
    expect(timingClassMs(1050)).toBe(1100);
    expect(timingClassMs(1999)).toBe(2000);
  });

  it("does not hold work that already passed the cap", () => {
    expect(timingClassMs(2000)).toBe(2000);
    expect(timingClassMs(5000)).toBe(5000);
  });

  it("fast and slow paths inside one class finish together", async () => {
    const makeClock = (start: number) => {
      let now = start;
      const clock: Clock = {
        now: () => now,
        sleep: async (ms) => {
          now += ms;
        },
      };
      return { clock, total: () => now };
    };
    // "no such account" (5 ms) vs "checked" (180 ms): same 200 ms class.
    for (const elapsed of [5, 90, 180, 199]) {
      const { clock, total } = makeClock(elapsed);
      await holdToTimingClass(0, AUTH_TIMING, clock);
      expect(total()).toBe(200);
    }
    // 210 ms vs 290 ms: same 300 ms class, distinct from the 200 class.
    for (const elapsed of [210, 290]) {
      const { clock, total } = makeClock(elapsed);
      await holdToTimingClass(0, AUTH_TIMING, clock);
      expect(total()).toBe(300);
    }
  });

  it("shapeJsonResponse pads JSON, preserves cookies, holds the class", async () => {
    let now = 10;
    const clock: Clock = {
      now: () => now,
      sleep: async (ms) => {
        now += ms;
      },
    };
    const headers = new Headers({ "content-type": "application/json" });
    headers.append("set-cookie", "__Host-a=1; Path=/; Secure; HttpOnly");
    headers.append("set-cookie", "__Host-b=2; Path=/; Secure; HttpOnly");
    const shaped = await shapeJsonResponse(
      new Response(JSON.stringify({ ok: true }), { status: 200, headers }),
      0,
      AUTH_TIMING,
      clock,
    );
    expect(now).toBe(200);
    expect(bytes(await shaped.text())).toBe(512);
    expect(shaped.headers.getSetCookie()).toHaveLength(2);
  });

  it("shapeJsonResponse leaves redirects unpadded but still timed", async () => {
    let now = 0;
    const clock: Clock = {
      now: () => now,
      sleep: async (ms) => {
        now += ms;
      },
    };
    const shaped = await shapeJsonResponse(
      new Response(null, { status: 302, headers: { location: "/dashboard" } }),
      0,
      AUTH_TIMING,
      clock,
    );
    expect(shaped.status).toBe(302);
    expect(shaped.headers.get("location")).toBe("/dashboard");
    expect(now).toBe(200);
  });
});
