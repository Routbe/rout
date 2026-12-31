/**
 * Admin root-subdomain claim review, split out of
 * subdomain-claims.functions.ts: the member dashboard imports its own
 * claim history there, so these handlers must not ship publicly.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";

/** Volledige audit-log van root-subdomein claims (alleen beheerders). */
export const adminListRootClaims = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .inputValidator((data: unknown) =>
    z
      .object({
        status: z.enum(["all", "pending_dns", "active", "failed_mail"]).default("all"),
        search: z.string().max(120).optional(),
      })
      .parse(data ?? {}),
  )
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("./admin.server");
    await assertAdminRole(context.userId);
    const { fetchRootClaims } = await import("@/lib/subdomain-claims.server");
    return fetchRootClaims({
      status: data.status,
      ...(data.search ? { search: data.search } : {}),
    });
  });

/** Handmatige promotie van `pending_dns` naar `active`. */
export const adminPromoteRootClaim = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((data: unknown) => z.object({ userId: z.string().uuid() }).parse(data))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("./admin.server");
    await assertAdminRole(context.userId);
    const { promoteClaim } = await import("@/lib/subdomain-claims.server");
    await promoteClaim(data.userId);
    return { ok: true };
  });

/** Herverstuurt de Brevo-notificaties van een claim (beheerder). */
export const adminResendClaimMail = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((data: unknown) => z.object({ claimId: z.string().uuid() }).parse(data))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("./admin.server");
    await assertAdminRole(context.userId);
    const { resendClaimMails } = await import("@/lib/subdomain-claims.server");
    return resendClaimMails(data.claimId);
  });

