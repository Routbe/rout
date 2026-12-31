import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ sql: vi.fn(), hitRateLimit: vi.fn() }));
vi.mock("@/shared/platform/neon", () => ({ sql: mocks.sql }));
vi.mock("@/shared/platform/rate-limit-db.server", () => ({ hitRateLimit: mocks.hitRateLimit }));

import { ANALYTICS_DEDUPE_WINDOW_SEC, recordLinkClick, recordVisit } from "./visits.server";
import { analyticsClientIp } from "./visits-request";

describe("public analytics abuse resistance", () => {
  it("ignores caller-supplied forwarded addresses", () => {
    const headers = new Headers({ "x-forwarded-for": "203.0.113.99" });
    expect(analyticsClientIp((name) => headers.get(name))).toBeNull();
    headers.set("x-real-ip", "203.0.113.10");
    expect(analyticsClientIp((name) => headers.get(name))).toBe("203.0.113.10");
  });

  beforeEach(() => {
    process.env["CONTACT_HASH_SALT"] = "x".repeat(32);
    mocks.sql.mockReset();
    mocks.hitRateLimit.mockReset();
    mocks.sql.mockResolvedValue([]);
  });

  it("allows at most one profile visit per visitor and profile per day", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: true });
    await recordVisit({ handle: "anna", space: "root", ip: "203.0.113.1", userAgent: "browser" });
    expect(ANALYTICS_DEDUPE_WINDOW_SEC).toBe(86_400);
    expect(mocks.hitRateLimit).toHaveBeenCalledWith(
      "profile-visit",
      expect.stringMatching(/:anna:root$/),
      { limit: 1, windowSec: 86_400 },
      { failClosed: true },
    );
  });

  it("allows at most one link click per visitor and block per day", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: true });
    mocks.sql
      .mockResolvedValueOnce([{ blocks: [{ id: "block-1", kind: "link" }] }])
      .mockResolvedValueOnce([{ recorded: true }]);
    await recordLinkClick({ handle: "anna", blockId: "block-1", space: "root", ip: "203.0.113.1", userAgent: "browser" });
    expect(mocks.hitRateLimit).toHaveBeenCalledWith(
      "profile-click",
      expect.stringMatching(/:anna:block-1$/),
      { limit: 1, windowSec: 86_400 },
      { failClosed: true },
    );
  });

  it("uses the same daily bucket when a visitor changes their user agent", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: true });
    await recordVisit({ handle: "anna", space: "root", ip: "203.0.113.1", userAgent: "browser-one" });
    await recordVisit({ handle: "anna", space: "root", ip: "203.0.113.1", userAgent: "browser-two" });
    const subjects = mocks.hitRateLimit.mock.calls.map((call) => call[1]);
    expect(subjects).toHaveLength(2);
    expect(subjects[0]).toBe(subjects[1]);
  });

  it("refuses invented block ids instead of creating arbitrary click series", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: true });
    mocks.sql.mockResolvedValueOnce([{ blocks: [{ id: "real-block", kind: "link" }] }]);
    await expect(recordLinkClick({ handle: "anna", blockId: "invented", space: "root", ip: "203.0.113.1", userAgent: "browser" }))
      .resolves.toEqual({ recorded: false });
    expect(mocks.sql).toHaveBeenCalledTimes(1);
  });

  it("fails closed without writing when the shared dedupe refuses", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: false });
    await expect(recordVisit({ handle: "anna", space: "root", userAgent: "browser" })).resolves.toEqual({ recorded: false });
    await expect(recordLinkClick({ handle: "anna", blockId: "block-1", space: "root", userAgent: "browser" })).resolves.toEqual({ recorded: false });
    expect(mocks.sql).not.toHaveBeenCalled();
  });
});
