import { createServerFn } from "@tanstack/react-start";
import { requireAuth } from "@/lib/auth/middleware";

/** The signed-in member's own referral funnel (visits → sign-ups → conversion). */
export const getReferralAnalytics = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { data: profile } = await context.db
      .from("profiles")
      .select("username")
      .eq("id", context.userId)
      .maybeSingle();
    const { fetchReferralAnalytics } = await import("@/lib/monitoring.server");
    return fetchReferralAnalytics(context.userId, (profile?.username as string | null) ?? null);
  });
