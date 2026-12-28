/**
 * First-admin claim, split out of bootstrap.functions.ts: onboarding
 * imports the public handle probes there, so the claim handler must
 * not ship in the public bundle. No UI imports it yet; it stays behind
 * the admin boundary until a bootstrap screen does.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/contracts/auth-middleware";

function validateBootstrapToken(data: unknown): { token: string } {
  return z.strictObject({ token: z.string().trim().min(16).max(512) }).parse(data);
}

/** Claims the first admin role with the server-configured, single-use token. */
export const claimFirstAdmin = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator(validateBootstrapToken)
  .handler(async ({ data, context }) => {
    const { claimBootstrapAdmin } = await import("@/contracts/owner-role.server");
    const ok = await claimBootstrapAdmin(context.userId, data.token);
    return { ok };
  });

