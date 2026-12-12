import { describe, expect, it } from "vitest";
import { CUSTOM_DOMAIN_GRACE_MS, nextCustomDomainStatus } from "./custom-domain-reverify";

const T0 = Date.UTC(2026, 11, 12);

describe("custom-domain re-verification (M5)", () => {
  it("keeps a healthy domain verified", () => {
    expect(nextCustomDomainStatus("verified", "ok", null, T0)).toEqual({ status: "verified", failingSince: null });
    expect(nextCustomDomainStatus("grace", "ok", T0 - 1000, T0)).toEqual({ status: "verified", failingSince: null });
  });
  it("stops resolving at the first failed check (fail-closed grace)", () => {
    expect(nextCustomDomainStatus("verified", "failed", null, T0)).toEqual({ status: "grace", failingSince: T0 });
  });
  it("deactivates after the grace window", () => {
    expect(nextCustomDomainStatus("grace", "failed", T0, T0 + CUSTOM_DOMAIN_GRACE_MS - 1).status).toBe("grace");
    expect(nextCustomDomainStatus("grace", "failed", T0, T0 + CUSTOM_DOMAIN_GRACE_MS))
      .toEqual({ status: "pending", failingSince: null });
  });
  it("never promotes an unverified domain from the cron", () => {
    expect(nextCustomDomainStatus("pending", "failed", null, T0).status).toBe("pending");
    expect(nextCustomDomainStatus("pointing", "failed", null, T0).status).toBe("pointing");
  });
});
