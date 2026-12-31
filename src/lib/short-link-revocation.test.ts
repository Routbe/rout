// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ query: vi.fn(), destination: vi.fn() }));
vi.mock("@/shared/platform/neon", () => ({ hasDatabase: () => true, sql: { query: mocks.query } }));
vi.mock("@/shared/platform/rate-limit.server", () => ({ enforceRateLimit: vi.fn(), RateLimitError: class extends Error {} }));
vi.mock("@/lib/security/safe-redirect.server", () => ({ safeExternalRedirect: mocks.destination }));
import { resolveShortLink } from "./short-link-redirect.server";
import { linkCache } from "./edge-link-cache";
const request = new Request("https://rout.be/s/code");
let status = "ok";
let frozen = false;
let ownerFailed = false;
describe("short-link revocation", () => {
  beforeEach(() => {
    vi.clearAllMocks(); status = "ok"; frozen = false; ownerFailed = false;
    mocks.destination.mockImplementation(async (url: string) => url);
    mocks.query.mockImplementation(async (sql: string) => {
      if (sql.includes("resolve_short_link")) return [{ id: "qr", status, target_url: "/about" }];
      if (sql.includes("p.status")) {
        if (ownerFailed) throw new Error("offline");
        return [{ status: frozen ? "frozen" : "active" }];
      }
      return [];
    });
    linkCache.set("code", { id: "stale", targetUrl: "/stale" });
  });
  it.each(["disabled", "expired", "suspended"])("rejects %s immediately even after a successful scan", async (next) => {
    expect(await resolveShortLink("code", request)).toMatchObject({ status: "ok", targetUrl: "/about" });
    status = next;
    expect(await resolveShortLink("code", request)).toEqual({ status: next });
    expect(mocks.query.mock.calls.filter(([sql]) => String(sql).includes("resolve_short_link"))).toHaveLength(2);
  });
  it("rejects a newly frozen owner instead of serving cached access", async () => {
    await resolveShortLink("code", request); frozen = true;
    expect(await resolveShortLink("code", request)).toEqual({ status: "paused" });
  });
  it("fails closed on database and owner-state lookup errors", async () => {
    ownerFailed = true;
    expect(await resolveShortLink("code", request)).toEqual({ status: "error" });
    mocks.query.mockRejectedValue(new Error("offline"));
    expect(await resolveShortLink("code", request)).toEqual({ status: "error" });
  });
});