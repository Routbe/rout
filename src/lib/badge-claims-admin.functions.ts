/**
 * Admin claim-link management, split out of badge-claims.functions.ts:
 * the public /claim/$token route imports the member handlers there, so
 * the admin handlers must not ship in the public bundle.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/shared/ports/admin-ports";
import { claimLinkInput } from "@/shared/lib/stamp-rules";

async function guard(userId: string) {
  const { assertAdminRole } = await import("./admin.server");
  await assertAdminRole(userId);
}

export const adminCreateClaimLink = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => claimLinkInput.parse(d))
  .handler(async ({ data, context }) => {
    await guard(context.userId);
    const { createClaimLink } = await import("./badge-claims-admin.server");
    return createClaimLink(context.userId, { ...data, reason: data.reason || null });
  });

export const adminListClaimLinks = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ badgeId: z.string().uuid() }).parse(d))
  .handler(async ({ data, context }) => {
    await guard(context.userId);
    const { listClaimLinks } = await import("./badge-claims-admin.server");
    return listClaimLinks(data.badgeId);
  });

export const adminRevokeClaimLink = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ id: z.string().uuid() }).parse(d))
  .handler(async ({ data, context }) => {
    await guard(context.userId);
    const { revokeClaimLink } = await import("./badge-claims-admin.server");
    return revokeClaimLink(context.userId, data.id);
  });

