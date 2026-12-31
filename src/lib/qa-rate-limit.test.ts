import { afterEach, expect, it, vi } from "vitest";
// The counter is a volatile in-process sketch now (zero-IP, db/0334);
// simulate its internal failure to prove fail-closed callers still
// refuse instead of waving public submissions through.
vi.mock("@/shared/platform/rate-limit-sketch.server", () => ({
  sketchHit: () => {
    throw new Error("sketch unavailable");
  },
  sketchPeek: () => {
    throw new Error("sketch unavailable");
  },
}));
import { hitRateLimit } from "@/shared/platform/rate-limit-db.server";
afterEach(() => vi.restoreAllMocks());
it("refuses Q&A and rewrite requests when the sketch counter fails", async () => {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  expect(await hitRateLimit("question-ask", "test", { limit: 5, windowSec: 60 }, { failClosed: true })).toEqual({ ok: false, retryAfter: 60 });
  expect(await hitRateLimit("qa-rewrite", "test", { limit: 3, windowSec: 60 }, { failClosed: true })).toEqual({ ok: false, retryAfter: 60 });
  // Non-fail-closed callers keep the legacy sign-in behaviour.
  expect(await hitRateLimit("auth", "test", { limit: 10, windowSec: 60 })).toEqual({ ok: true, retryAfter: 0 });
});
