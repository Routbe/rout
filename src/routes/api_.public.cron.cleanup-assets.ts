import { createFileRoute } from "@tanstack/react-router";

/** Daily cleanup (Scaleway + Neon). Header: CRON_SECRET. Any failed task answers 500. */
async function handle(request: Request) {
  const { cronGuard } = await import("@/lib/cron-auth");
  const denied = await cronGuard(request);
  if (denied) return denied;
  const { cleanupReport } = await import("@/lib/cron/cleanup-report");
  const { purgeExpiredAssets } = await import("@/lib/assets.server");
  const { purgeExpiredSharedFiles } = await import("@/lib/storage/shared-files.server");
  const { purgeExpiredAltcha } = await import("@/lib/altcha.server");
  const { purgeExpiredSecurityCodes } = await import("@/lib/security-code.server");
  const { runDnsPropagationCheck } = await import("@/lib/subdomain-claims.server");
  const { qaMaintenance } = await import("@/lib/questions.server");
  const { attestationSweep } = await import("@/lib/org-attestation/attestation.server");
  const { pingRecentLandingPages } = await import("@/lib/indexnow/indexnow.server");
  // The single daily job (Vercel Hobby allows one): every task runs independently,
  // but the run only reports success when all of them succeeded.
  // attestationSweep purges organisation review documents due after 7 days (db/0300).
  const [assets, sharedFiles, altcha, securityCodes, dns, qaPrivacy, organisationTrust, indexNow] =
    await Promise.allSettled([
      purgeExpiredAssets(),
      purgeExpiredSharedFiles(),
      purgeExpiredAltcha(),
      purgeExpiredSecurityCodes(),
      runDnsPropagationCheck(),
      qaMaintenance(),
      attestationSweep(),
      pingRecentLandingPages(),
    ]);
  const { status, body } = cleanupReport({
    assets, sharedFiles, altcha, securityCodes, dns, qaPrivacy, organisationTrust, indexNow,
  });
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

export const Route = createFileRoute("/api_/public/cron/cleanup-assets")({
  server: {
    handlers: {
      GET: async ({ request }) => handle(request),
      POST: async ({ request }) => handle(request),
    },
  },
});
