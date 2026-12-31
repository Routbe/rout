import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";

/**
 * Consent-screen server functions for the Device Flow (RFC 8628).
 * Member session required (never developer access); lookups and
 * decisions are rate-limited per member so user codes cannot be
 * brute-forced through a signed-in account either. Approving also
 * requires a fresh user-verifying passkey proof (passkey-only,
 * single-use step-up, spent by the guard): a stolen or unattended
 * session alone can never approve a code someone else started
 * (RFC 8628 §5.4). Denying never requires a proof.
 */

async function deviceRateLimit(userId: string): Promise<boolean> {
  const { hitRateLimit } = await import("@/shared/platform/rate-limit-db.server");
  const rl = await hitRateLimit(
    "oauth-device-consent",
    userId,
    { limit: 20, windowSec: 600 },
    { failClosed: true },
  );
  return rl.ok;
}

const codeSchema = z.object({ userCode: z.string().min(4).max(32) }).strict();

export const describeDeviceRequest = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((data: unknown) => codeSchema.parse(data))
  .handler(async ({ data, context }) => {
    if (!(await deviceRateLimit(context.userId)))
      return { ok: false as const, error: "rate_limited" };
    const { describeDeviceAuthorization } = await import("./device-flow.server");
    const prompt = await describeDeviceAuthorization(data.userCode);
    if (!prompt) return { ok: false as const, error: "invalid_code" };
    return { ok: true as const, prompt, accountEmail: context.user.email };
  });

export const decideDeviceRequest = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((data: unknown) => codeSchema.extend({ approve: z.boolean() }).parse(data))
  .handler(async ({ data, context }) => {
    if (!(await deviceRateLimit(context.userId)))
      return { ok: false as const, error: "rate_limited" };
    if (data.approve) {
      // Spend the single-use passkey proof only on a live pending code,
      // never on a typo; the decision itself stays atomic in the DB.
      const { describeDeviceAuthorization } = await import("./device-flow.server");
      if (!(await describeDeviceAuthorization(data.userCode)))
        return { ok: false as const, error: "invalid_code" };
      const { requirePasskeyStepUp } = await import("@/lib/auth/step-up-guard.server");
      await requirePasskeyStepUp(context.userId, "oauth_device_approve");
    }
    const { decideDeviceAuthorization } = await import("./device-flow.server");
    const result = await decideDeviceAuthorization(context.userId, data.userCode, data.approve);
    if (!result.ok) return { ok: false as const, error: "invalid_code" };
    return { ok: true as const, status: result.status ?? (data.approve ? "approved" : "denied") };
  });
