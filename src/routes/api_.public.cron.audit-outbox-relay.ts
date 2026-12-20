import { createFileRoute } from "@tanstack/react-router";

/** Audit-outbox relay (db/0335): drains enqueued security events into the hash chain. cronGuard-protected. */
async function handle(request: Request) {
  const { cronGuard } = await import("@/lib/cron-auth");
  const denied = await cronGuard(request);
  if (denied) return denied;
  const { relayAuditOutbox, auditOutboxPending } = await import("@/lib/audit-log.server");
  let delivered = 0, failed = 0, dead = 0;
  for (let i = 0; i < 20; i++) {
    const r = await relayAuditOutbox(500);
    delivered += r.delivered; failed += r.failed; dead += r.dead;
    if (r.delivered === 0) break;
  }
  const pending = await auditOutboxPending();
  // Dead letters / stuck rows are a loud failure, never a green cron.
  return Response.json({ success: pending === 0, delivered, failed, dead, pending }, { status: pending === 0 ? 200 : 500 });
}

export const Route = createFileRoute("/api_/public/cron/audit-outbox-relay")({
  server: { handlers: { POST: async ({ request }) => handle(request), GET: async ({ request }) => handle(request) } },
});
