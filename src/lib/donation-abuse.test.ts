import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  assertHuman: vi.fn(),
  assertPaymentAttemptAllowed: vi.fn(),
  startDonation: vi.fn(),
}));
vi.mock("@tanstack/react-start", () => ({
  createServerFn: () => {
    const chain = {
      middleware: () => chain,
      inputValidator: () => chain,
      handler: (handler: unknown) => handler,
    };
    return chain;
  },
}));
vi.mock("@tanstack/react-start/server", () => ({ getRequest: () => new Request("https://rout.be/u/anna/donate") }));
vi.mock("@/lib/auth/middleware", () => ({ requireAuth: {} }));
vi.mock("@/lib/altcha.server", () => ({ assertHuman: mocks.assertHuman }));
vi.mock("@/lib/payment-attempt-limit.server", () => ({ assertPaymentAttemptAllowed: mocks.assertPaymentAttemptAllowed }));
vi.mock("@/lib/verification.server", () => ({ trustedCheckoutOrigin: () => "https://rout.be" }));
vi.mock("@/lib/donations.server", () => ({ startDonation: mocks.startDonation }));

import { startDonationCheckout } from "./donations.functions";

const invoke = startDonationCheckout as unknown as (arg: { data: unknown }) => Promise<unknown>;
const data = {
  handle: "Anna",
  amountCents: 500,
  origin: "https://rout.be",
  altcha: "proof",
};

describe("public donation abuse controls", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.assertHuman.mockResolvedValue(undefined);
    mocks.assertPaymentAttemptAllowed.mockResolvedValue(undefined);
    mocks.startDonation.mockResolvedValue({ ok: true, url: "https://checkout.stripe.com/test", donationId: "donation" });
  });

  it("applies the shared per-visitor and per-creator limits before creating a donation", async () => {
    await invoke({ data });
    expect(mocks.assertHuman).toHaveBeenCalledWith("proof");
    expect(mocks.assertPaymentAttemptAllowed).toHaveBeenCalledWith(expect.any(Request), "donation:anna");
    expect(mocks.startDonation).toHaveBeenCalledOnce();
  });

  it("creates no unpaid row or checkout when the shared limit refuses", async () => {
    mocks.assertPaymentAttemptAllowed.mockRejectedValue(new Error("payment_rate_limited"));
    await expect(invoke({ data })).rejects.toThrow("payment_rate_limited");
    expect(mocks.startDonation).not.toHaveBeenCalled();
  });
});
