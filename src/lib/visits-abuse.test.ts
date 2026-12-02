import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ sql: vi.fn(), hitRateLimit: vi.fn() }));
vi.mock("@/lib/neon", () => ({ sql: mocks.sql }));
vi.mock("@/lib/rate-limit-db.server", () => ({ hitRateLimit: mocks.hitRateLimit }));

import { ANALYTICS_DEDUPE_WINDOW_SEC, recordLinkClick, recordVisit } from "./visits.server";

describe("public analytics abuse resistance", () => {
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

  it("fails closed without writing when the shared dedupe refuses", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: false });
    await expect(recordVisit({ handle: "anna", space: "root", userAgent: "browser" })).resolves.toEqual({ recorded: false });
    await expect(recordLinkClick({ handle: "anna", blockId: "block-1", space: "root", userAgent: "browser" })).resolves.toEqual({ recorded: false });
    expect(mocks.sql).not.toHaveBeenCalled();
  });
});
