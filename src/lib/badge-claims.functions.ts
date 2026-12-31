import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";
import { stampToken as token } from "@/shared/lib/stamp-rules";

export const getStampClaim = createServerFn({ method: "GET" })
  .inputValidator((d: { token: string }) => z.object({ token }).parse(d))
  .handler(async ({ data }) => {
    const { previewClaim } = await import("./badge-claims.server");
    return previewClaim(data.token);
  });

export const redeemStampClaim = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ token }).parse(d))
  .handler(async ({ data, context }) => {
    const { enforceRateLimit } = await import("@/shared/platform/rate-limit.server");
    enforceRateLimit(`stamp-claim:${context.userId}`, 20, 60_000);
    const { redeemClaim } = await import("./badge-claims.server");
    return { result: await redeemClaim(data.token, context.userId) };
  });
