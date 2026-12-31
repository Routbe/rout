import { clientIp, hitRateLimit } from "@/shared/platform/rate-limit-db.server";

export const PAYMENT_ATTEMPT_IP_RULE = { limit: 10, windowSec: 3600 } as const;
export const PAYMENT_ATTEMPT_CREATOR_RULE = { limit: 200, windowSec: 86_400 } as const;

/** Bounds provider objects without charging or restricting the payer's checkout itself. */
export async function assertPaymentAttemptAllowed(request: Request, creator: string): Promise<void> {
  const ip = clientIp(request);
  const [byIp, byCreator] = await Promise.all([
    hitRateLimit("payment-attempt-ip", `${creator}:${ip}`, PAYMENT_ATTEMPT_IP_RULE, { failClosed: true }),
    hitRateLimit("payment-attempt-creator", creator, PAYMENT_ATTEMPT_CREATOR_RULE, { failClosed: true }),
  ]);
  if (!byIp.ok || !byCreator.ok) throw new Error("payment_rate_limited");
}
