// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ get: vi.fn(), claim: vi.fn(), status: vi.fn(), sql: vi.fn() }));
vi.mock("@/shared/platform/neon", () => ({ sql: mocks.sql }));
vi.mock("./payments/verification-payment-store.server", () => ({ getPayment: mocks.get, claimPaid: mocks.claim, setPaymentStatus: mocks.status }));
import { finalizeCardPayment } from "./verification.server";
const opts = { userId: "member", paymentId: "payment", intentId: "pi_paid" };
const record = { id: "payment", user_id: "member", status: "open", provider: "stripe", provider_ref: "pi_paid", amount_cents: 399, donation_cents: 0, currency: "EUR" };
const paid = { status: "succeeded", metadata: { payment_id: "payment", user_id: "member" }, amount_received: 399, currency: "eur" };
describe("server-confirmed verification payment binding", () => {
  beforeEach(() => {
    vi.clearAllMocks(); vi.stubEnv("STRIPE_SECRET_KEY", "test-only-key");
    mocks.get.mockResolvedValue(record); mocks.claim.mockResolvedValue(false);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(paid)));
  });
  afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });
  it("refuses another member's payment without contacting Stripe", async () => {
    mocks.get.mockResolvedValue({ ...record, user_id: "other" });
    expect(await finalizeCardPayment(opts)).toEqual({ ok: false, reason: "not_found" });
    expect(fetch).not.toHaveBeenCalled(); expect(mocks.claim).not.toHaveBeenCalled();
  });
  it.each([{}, { payment_id: "other", user_id: "member" }, { payment_id: "payment", user_id: "other" }])("refuses missing or mismatched metadata %j", async (metadata) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ ...paid, metadata })));
    expect(await finalizeCardPayment(opts)).toEqual({ ok: false, reason: "not_found" });
    expect(mocks.claim).not.toHaveBeenCalled();
  });
  it.each([{ amount_received: 1 }, { currency: "usd" }, { amount_received: undefined }])("refuses underpayment, wrong currency or absent collected amount %j", async (overrides) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ ...paid, ...overrides })));
    expect(await finalizeCardPayment(opts)).toEqual({ ok: false, reason: "not_paid" });
    expect(mocks.claim).not.toHaveBeenCalled();
  });
  it.each([{ provider: "sepa" }, { provider_ref: "pi_other" }])("refuses a different provider or attached intent %j", async (overrides) => {
    mocks.get.mockResolvedValue({ ...record, ...overrides });
    expect(await finalizeCardPayment(opts)).toEqual({ ok: false, reason: "not_found" });
    expect(mocks.claim).not.toHaveBeenCalled();
  });
  it("does not activate an unpaid intent", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ ...paid, status: "requires_payment_method" })));
    expect(await finalizeCardPayment(opts)).toMatchObject({ ok: false, reason: "not_paid" });
    expect(mocks.claim).not.toHaveBeenCalled();
  });
  it("activates only a matching provider-confirmed amount and identity", async () => {
    expect(await finalizeCardPayment(opts)).toMatchObject({ ok: true, status: "succeeded" });
    expect(mocks.claim).toHaveBeenCalledWith("payment", "pi_paid");
  });
  it.each(["one_time", "monthly", "yearly"])("includes the initial %s contribution in the required collected amount", async (plan) => {
    mocks.get.mockResolvedValue({ ...record, donation_plan: plan, donation_cents: 100 });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ ...paid, amount_received: 499 })));
    expect(await finalizeCardPayment(opts)).toMatchObject({ ok: true });
    expect(mocks.claim).toHaveBeenCalledWith("payment", "pi_paid");
  });
  it("refuses a base-only payment when a contribution was included", async () => {
    mocks.get.mockResolvedValue({ ...record, donation_cents: 100 });
    expect(await finalizeCardPayment(opts)).toMatchObject({ ok: false, reason: "not_paid" });
    expect(mocks.claim).not.toHaveBeenCalled();
  });
});