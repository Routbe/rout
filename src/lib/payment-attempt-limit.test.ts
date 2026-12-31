import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ hitRateLimit: vi.fn(), clientIp: vi.fn(() => "203.0.113.10") }));
vi.mock("@/shared/platform/rate-limit-db.server", () => ({ hitRateLimit: mocks.hitRateLimit, clientIp: mocks.clientIp }));

import {
  assertPaymentAttemptAllowed,
  PAYMENT_ATTEMPT_CREATOR_RULE,
  PAYMENT_ATTEMPT_IP_RULE,
} from "./payment-attempt-limit.server";

const request = new Request("https://rout.be/anna/tip");

describe("payment attempt limits", () => {
  beforeEach(() => mocks.hitRateLimit.mockReset());

  it("allows ten attempts per visitor and creator per hour", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: true });
    await assertPaymentAttemptAllowed(request, "tip:anna");
    expect(PAYMENT_ATTEMPT_IP_RULE).toEqual({ limit: 10, windowSec: 3600 });
    expect(mocks.hitRateLimit).toHaveBeenCalledWith("payment-attempt-ip", "tip:anna:203.0.113.10", PAYMENT_ATTEMPT_IP_RULE, { failClosed: true });
  });

  it("allows two hundred attempts per creator per day", async () => {
    mocks.hitRateLimit.mockResolvedValue({ ok: true });
    await assertPaymentAttemptAllowed(request, "tip:anna");
    expect(PAYMENT_ATTEMPT_CREATOR_RULE).toEqual({ limit: 200, windowSec: 86_400 });
    expect(mocks.hitRateLimit).toHaveBeenCalledWith("payment-attempt-creator", "tip:anna", PAYMENT_ATTEMPT_CREATOR_RULE, { failClosed: true });
  });

  it("refuses the provider call when either shared counter is exhausted", async () => {
    mocks.hitRateLimit.mockResolvedValueOnce({ ok: true }).mockResolvedValueOnce({ ok: false });
    await expect(assertPaymentAttemptAllowed(request, "tip:anna")).rejects.toThrow("payment_rate_limited");
  });
});
