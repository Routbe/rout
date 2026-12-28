/**
 * Admin review of developer-app verification requests, split out of
 * console.functions.ts: member console pages import that file, so
 * these admin handlers must not ship in the public bundle. No admin UI
 * imports them yet; they stay behind the admin boundary until one does.
 */
import { requireDeveloperAccess } from "@/contracts/developer-access";
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

/* ------------------------------------------------------ admin review ---- */

export const listAppVerificationRequests = createServerFn({ method: "GET" })
  .middleware([requireDeveloperAccess])
  .handler(async ({ context }) => {
    const { assertAdminRole } = await import("@/contracts/admin-assert.server");
    await assertAdminRole(context.userId);
    const { listPendingVerifications } = await import("@/contracts/oauth-review.server");
    return listPendingVerifications();
  });

export const reviewAppVerificationRequest = createServerFn({ method: "POST" })
  .middleware([requireDeveloperAccess])
  .inputValidator((data: unknown) =>
    z.object({ requestId: z.string().uuid(), approve: z.boolean() }).strict().parse(data),
  )
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/contracts/admin-assert.server");
    await assertAdminRole(context.userId);
    const { reviewVerification } = await import("@/contracts/oauth-review.server");
    const reviewed = await reviewVerification(context.userId, data.requestId, data.approve);
    const { later, recipient, sendSiteMail, siteOrigin } = await import("@/lib/site-mail.server");
    later(async () => {
      const owner = reviewed?.ownerUserId;
      if (typeof owner !== "string") return;
      const r = await recipient(owner);
      const { appReviewMail } = await import("@/emails/site-mails");
      await sendSiteMail(r.email, appReviewMail({ lang: r.lang, name: r.name, app: reviewed?.name || "je app", approved: data.approve, consoleUrl: `${siteOrigin()}/developers` }), ["console", "app-review"]);
    });
    return { ok: true };
  });

