/**
 * Member card activation, split out of the card admin handler file: the
 * public /t tap route imports this file, so it must never carry the
 * admin batch/station handlers into the public bundle.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";

export type CardActivationResult = { status: "activated" } | { status: "denied" } | { status: "limited" };

/** First tap of a new card while signed in: links the unclaimed card to the member. */
export const activateCardFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) =>
    z.object({ p: z.string().max(64), m: z.string().max(64), code: z.string().max(32).nullable().optional() }).strict().parse(d),
  )
  .handler(async ({ data, context }): Promise<CardActivationResult> => {
    const { setResponseHeader } = await import("@tanstack/react-start/server");
    setResponseHeader("cache-control", "no-store");
    const { hitRateLimit } = await import("@/shared/platform/rate-limit-db.server");
    const limit = await hitRateLimit("card-activate", context.userId, { limit: 10, windowSec: 600 }, { failClosed: true }).catch(() => ({ ok: false }));
    if (!limit.ok) return { status: "limited" };
    try {
      const { activateMemberCard } = await import("@/lib/vault/sdm-tap.server");
      await activateMemberCard(context.userId, { p: data.p, m: data.m }, data.code ?? null);
      return { status: "activated" };
    } catch {
      return { status: "denied" };
    }
  });
