/**
 * Admin trust-review queue, split out of attestation.functions.ts:
 * public workspace pages import the public trust read there, so the
 * review handlers must not ship in the public bundle.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireSudo } from "@/contracts/auth-middleware";

/** Admin queue; the database returns null unless the caller is a full admin with 2FA. */
export const adminListTrustReviews = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .handler(async () => (await import("./attestation.server")).adminReviews());

export const adminOpenTrustEvidence = createServerFn({ method: "POST" })
  .middleware([requireAuth, requireSudo("trust_evidence_review")])
  .inputValidator((d) => z.object({ id: z.string().uuid() }).parse(d))
  .handler(async ({ data, context }) => (await import("./attestation.server")).adminOpenEvidence(data.id, context.sudoJti));

export const adminDecideTrustEvidence = createServerFn({ method: "POST" })
  .middleware([requireAuth, requireSudo("trust_evidence_review")])
  .inputValidator((d) =>
    z.object({ id: z.string().uuid(), approve: z.boolean(), code: z.enum(["insufficient", "mismatch", "unreadable"]).nullable() }).parse(d),
  )
  .handler(async ({ data, context }) => (await import("./attestation.server")).adminDecide(data.id, data.approve, data.code, context.sudoJti));

