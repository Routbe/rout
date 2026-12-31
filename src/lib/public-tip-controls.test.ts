// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ feature: vi.fn(), human: vi.fn(), limits: vi.fn(), creator: vi.fn(), workspace: vi.fn() }));
vi.mock("@tanstack/react-start", () => ({ createServerFn: () => {
  const chain = { middleware: () => chain, inputValidator: () => chain, handler: (h: unknown) => h }; return chain;
} }));
vi.mock("@tanstack/react-start/server", () => ({ getRequest: () => new Request("https://rout.be/anna/tip") }));
vi.mock("@/lib/auth/middleware", () => ({ requireAuth: {} }));
vi.mock("@/shared/platform/platform-features.server", () => ({ assertPlatformFeature: mocks.feature }));
vi.mock("./altcha.server", () => ({ assertHuman: mocks.human }));
vi.mock("./payment-attempt-limit.server", () => ({ assertPaymentAttemptAllowed: mocks.limits }));
vi.mock("./verification.server", () => ({ trustedCheckoutOrigin: () => "https://rout.be" }));
vi.mock("./tip-page.server", () => ({ startPspTip: mocks.creator }));
vi.mock("./workspace-support.server", () => ({ startWsSupportPayment: mocks.workspace }));
import { startTipPayment } from "./tip-page.functions";
import { startWsSupportTip } from "./workspace-support.functions";
type Invoke = (arg: { data: unknown }) => Promise<unknown>;
const data = { handle: "Anna", slug: "Team", amountCents: 500, method: "card", origin: "https://rout.be", altcha: "proof" };
describe.each([
  ["creator", startTipPayment as unknown as Invoke, mocks.creator, "tip:anna"],
  ["workspace", startWsSupportTip as unknown as Invoke, mocks.workspace, "workspace-tip:team"],
] as const)("public %s tip controls", (_kind, invoke, provider, key) => {
  beforeEach(() => {
    vi.clearAllMocks(); mocks.feature.mockResolvedValue(undefined); mocks.human.mockResolvedValue(undefined);
    mocks.limits.mockResolvedValue(undefined); provider.mockResolvedValue({ ok: true });
  });
  it("keeps legitimate anonymous checkout behind a single-use proof and shared limits", async () => {
    expect(await invoke({ data })).toEqual({ ok: true });
    expect(mocks.human).toHaveBeenCalledWith("proof");
    expect(mocks.limits).toHaveBeenCalledWith(expect.any(Request), key);
    expect(provider).toHaveBeenCalledOnce();
  });
  it("never contacts the payment provider on a rejected proof", async () => {
    mocks.human.mockRejectedValue(new Error("altcha_invalid"));
    await expect(invoke({ data })).rejects.toThrow("altcha_invalid");
    expect(provider).not.toHaveBeenCalled(); expect(mocks.limits).not.toHaveBeenCalled();
  });
  it("fails closed before provider creation on exhausted or unavailable limits", async () => {
    mocks.limits.mockRejectedValue(new Error("payment_rate_limited"));
    await expect(invoke({ data })).rejects.toThrow("payment_rate_limited");
    expect(provider).not.toHaveBeenCalled();
  });
});