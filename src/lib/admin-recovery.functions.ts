/**
 * Admin passkey-recovery queue — ROUT / Delplanche.
 *
 * Split out of auth/quarantine.functions.ts so the handlers live behind
 * the admin boundary and reach the recovery domain only through
 * DomainEventPort. The one-time binding link is minted adapter-side;
 * the raw token never crosses the port into rout-admin.
 */
import { createServerFn } from "@tanstack/react-start";
import { domainEventPort, requireAuth } from "@/shared/ports/admin-ports";

/** Admin queue for passkey-less (quarantined) accounts asking to get back in. */
export const listRecoveryRequestsFn = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    return domainEventPort().listRecoveryRequests(context.userId);
  });

type Decision = { id: string; note?: string | null };
const decision = (input: Decision) => {
  if (!input || typeof input.id !== "string" || !/^[0-9a-f-]{36}$/i.test(input.id))
    throw new Error("invalid_id");
  const note = typeof input.note === "string" ? input.note.trim().slice(0, 1000) || null : null;
  return { id: input.id, note };
};

/** Approve AFTER out-of-band identity verification. The binding link is shown once. */
export const approveRecoveryRequestFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator(decision)
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    if (!data.note) throw new Error("verification_note_required");
    return domainEventPort().approveRecoveryRequest(context.userId, data.id, data.note);
  });

export const denyRecoveryRequestFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator(decision)
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    return domainEventPort().denyRecoveryRequest(context.userId, data.id, data.note);
  });
