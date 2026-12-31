// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ guard: vi.fn(), proof: vi.fn(), current: vi.fn(), start: vi.fn() }));
vi.mock("@tanstack/react-router", () => ({ createFileRoute: () => (options: unknown) => ({ options }) }));
vi.mock("@/lib/api-guard.server", () => ({ guardRequest: mocks.guard }));
vi.mock("@/lib/altcha.server", () => ({ verifyAltcha: mocks.proof }));
vi.mock("@/lib/auth/session.server", () => ({ currentUser: mocks.current }));
vi.mock("@/lib/support/support.server", () => ({ startSupport: mocks.start }));
vi.mock("@/shared/platform/neon", () => ({ withDbContext: async (_context: unknown, run: () => Promise<unknown>) => run() }));
vi.mock("@/shared/platform/rate-limit-db.server", () => ({ hitRateLimit: async () => ({ ok: true }), clientIp: () => "test" }));
import { Route } from "@/routes/api_.v1.support.checkout";
const handler = (Route as unknown as { options: { server: { handlers: { POST: (arg: { request: Request }) => Promise<Response> } } } }).options.server.handlers.POST;
const request = (origin = "https://rout.be", level = 2) => new Request("https://rout.be/api/v1/support/checkout", {
  method: "POST", headers: { origin, "content-type": "application/json" },
  body: JSON.stringify({ level, rail: "stripe", amountCents: 500, altcha: "proof" }),
});
describe("public support checkout guards", () => {
  beforeEach(() => {
    vi.clearAllMocks(); mocks.guard.mockReturnValue(null); mocks.proof.mockResolvedValue({ ok: true }); mocks.current.mockResolvedValue(null);
    mocks.start.mockImplementation(async ({ level, signedIn }: { level: number; signedIn: boolean }) => level === 1 && !signedIn
      ? { ok: false, reason: "sign_in_required" } : { ok: true, rail: "stripe", url: "https://checkout.stripe.com/test" });
  });
  it("refuses a foreign origin before any checkout work", async () => {
    expect((await handler({ request: request("https://evil.example") })).status).toBe(403);
    expect(mocks.start).not.toHaveBeenCalled(); expect(mocks.proof).not.toHaveBeenCalled();
  });
  it("refuses invalid proof before creating a donation", async () => {
    mocks.proof.mockResolvedValue({ ok: false });
    expect((await handler({ request: request() })).status).toBe(400); expect(mocks.start).not.toHaveBeenCalled();
  });
  it("refuses an exceeded request limit before creating a donation", async () => {
    mocks.guard.mockReturnValue(new Response(null, { status: 429 }));
    expect((await handler({ request: request() })).status).toBe(429); expect(mocks.start).not.toHaveBeenCalled();
  });
  it.each([2, 3])("allows intended anonymous privacy level %i only after the proof", async (level) => {
    expect((await handler({ request: request("https://rout.be", level) })).status).toBe(200);
    expect(mocks.proof).toHaveBeenCalledWith("proof", expect.objectContaining({ action: "form" })); expect(mocks.start).toHaveBeenCalledWith(expect.objectContaining({ signedIn: false, level }));
  });
  it("requires sign-in for identity-linked level one", async () => {
    expect((await handler({ request: request("https://rout.be", 1) })).status).toBe(401);
  });
});