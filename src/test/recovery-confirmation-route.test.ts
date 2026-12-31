// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ limit: vi.fn(), proof: vi.fn(), issue: vi.fn(), file: vi.fn() }));
vi.mock("@tanstack/react-router", () => ({ createFileRoute: () => (options: unknown) => ({ options }) }));
vi.mock("@/shared/platform/rate-limit-db.server", () => ({ hitRateLimit: mocks.limit, clientIp: () => "192.0.2.1", sha256Hex: async () => "mailbox-digest" }));
vi.mock("@/lib/altcha.server", () => ({ verifyAltcha: mocks.proof }));
vi.mock("@/lib/auth/recovery-email.server", () => ({ issueRecoveryConfirmation: mocks.issue }));
vi.mock("@/lib/auth/quarantine.server", () => ({ fileRecoveryRequest: mocks.file }));
import { Route } from "@/routes/api_.auth-passkey.recovery";
const post = (Route as unknown as { options: { server: { handlers: { POST: (arg: { request: Request }) => Promise<Response> } } } }).options.server.handlers.POST;
const request = (body: Record<string, unknown>) => new Request("https://rout.be/api/auth-passkey/recovery", {
  method: "POST", headers: { "content-type": "application/json", "x-altcha": "proof" }, body: JSON.stringify(body),
});
describe("recovery confirmation HTTP boundary", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.limit.mockResolvedValue({ ok: true, retryAfter: 0 });
    mocks.proof.mockResolvedValue({ ok: true });
    mocks.issue.mockResolvedValue("A".repeat(43)); mocks.file.mockResolvedValue(true);
  });
  it("starting recovery issues a challenge but never files a request", async () => {
    const response = await post({ request: request({ email: "LOCKED@example.test", note: "note" }) });
    expect(response.status).toBe(202);
    expect(await response.json()).toEqual({ ok: true, challenge: "A".repeat(43) });
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(mocks.issue).toHaveBeenCalledWith("locked@example.test", "note", expect.any(Request));
    expect(mocks.file).not.toHaveBeenCalled();
    expect(mocks.limit).toHaveBeenNthCalledWith(2, "recovery-email", "mailbox-digest", { limit: 3, windowSec: 600 }, { failClosed: true });
  });
  it("confirmation forwards only the mailbox proof, never a replacement note", async () => {
    const response = await post({ request: request({ action: "confirm", email: "locked@example.test", challenge: "A".repeat(43), code: "123456", note: "replacement" }) });
    expect(response.status).toBe(202);
    expect(mocks.file).toHaveBeenCalledExactlyOnceWith("locked@example.test", "A".repeat(43), "123456");
    expect(mocks.issue).not.toHaveBeenCalled();
  });
  it("wrong, expired or replayed proof is refused without success", async () => {
    mocks.file.mockResolvedValue(false);
    const response = await post({ request: request({ action: "confirm", email: "locked@example.test", challenge: "bad", code: "123456" }) });
    expect(response.status).toBe(400); expect(await response.json()).toEqual({ code: "confirmation_invalid" });
  });
  it("confirmation storage failure fails closed without leaking error details", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    mocks.file.mockRejectedValue(new Error("private@example.test"));
    const response = await post({ request: request({ action: "confirm", email: "locked@example.test", code: "123456" }) });
    expect(response.status).toBe(503); expect(await response.json()).toEqual({ code: "confirmation_unavailable" });
    expect(log).toHaveBeenCalledWith("[recovery] confirmation_unavailable"); log.mockRestore();
  });
  it("both issuing and confirming require the bot proof", async () => {
    mocks.proof.mockResolvedValue({ ok: false });
    for (const action of [undefined, "confirm"]) {
      expect((await post({ request: request({ email: "locked@example.test", action }) })).status).toBe(400);
    }
    expect(mocks.issue).not.toHaveBeenCalled(); expect(mocks.file).not.toHaveBeenCalled();
  });
  it("an exceeded IP limit prevents any confirmation or email work", async () => {
    mocks.limit.mockResolvedValue({ ok: false, retryAfter: 60 });
    expect((await post({ request: request({ email: "locked@example.test", action: "confirm" }) })).status).toBe(429);
    expect(mocks.proof).not.toHaveBeenCalled(); expect(mocks.file).not.toHaveBeenCalled();
    expect(mocks.limit).toHaveBeenCalledWith("auth", expect.any(String), expect.any(Object), { failClosed: true });
  });
  it("mailbox throttle has the same opaque response and never sends or files", async () => {
    mocks.limit.mockResolvedValueOnce({ ok: true }).mockResolvedValueOnce({ ok: false });
    const response = await post({ request: request({ email: "locked@example.test" }) });
    expect(response.status).toBe(202);
    expect(await response.json()).toEqual({ ok: true, challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
    expect(mocks.issue).not.toHaveBeenCalled(); expect(mocks.file).not.toHaveBeenCalled();
  });
});