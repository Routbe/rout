import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { z } from "zod";

/**
 * Public: hands out a fresh signed memory-hard proof-of-work challenge.
 * Difficulty adapts to abuse signals only — repeated failed sign-ins for
 * this identity and challenge velocity from this egress network raise the
 * tier; a normal sign-in stays at tier 0. The challenge is bound to the
 * request host, the action class and the egress bucket (altcha.server.ts).
 */
export const getAltchaChallenge = createServerFn({ method: "POST" })
  .inputValidator((data: unknown) =>
    z
      .object({
        identityHash: z.string().min(16).max(128).optional().nullable(),
        action: z.enum(["auth", "form"]).optional(),
      })
      .parse(data ?? {}),
  )
  .handler(async ({ data }) => {
    try {
      const { createAltchaChallenge, identityFailureCount, powBindingFor, egressBucket } =
        await import("./altcha.server");
      const request = getRequest();
      const failures = await identityFailureCount(data.identityHash);
      let tier: 0 | 1 | 2 = failures >= 3 ? 2 : failures >= 1 ? 1 : 0;
      // Egress velocity: many challenges from one network in 10 minutes
      // raise the tier for that network only. Fail-open on store errors —
      // a broken counter must never lock everybody out of sign-in.
      try {
        const { hitRateLimit, peekRateLimit } = await import("@/shared/platform/rate-limit-db.server");
        const bucket = egressBucket(request);
        const recent = await peekRateLimit("pow-challenge", bucket, 600);
        if (recent >= 60) tier = 2;
        else if (recent >= 20 && tier < 1) tier = 1;
        await hitRateLimit("pow-challenge", bucket, { limit: 600, windowSec: 600 });
      } catch {
        // velocity signal unavailable; identity tier still applies
      }
      const binding = await powBindingFor(request, data.action ?? "form");
      const challenge = await createAltchaChallenge({ tier, binding });
      return { ...challenge, hard: tier === 2 };
    } catch (err) {
      // Surface the exact cause in the server logs instead of a bare 500.
      console.error("[pow] challenge generation failed:", err);
      throw err;
    }
  });
