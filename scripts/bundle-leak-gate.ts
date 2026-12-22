/**
 * Bundle leak gate (build output, not source).
 *
 * The route-tree grep in CI proves admin *routes* are excluded from a
 * public build. It cannot prove admin *code* is absent: a shared shell,
 * hook or `.functions.ts` file imported by a public page registers every
 * server function in that file on the public deployment, and a lazy
 * admin chunk that constant-folding fails to drop still ships.
 *
 * This gate scans the actual `dist/` output (client assets, SSR/server
 * bundle, HTML, JSON, source maps and file names) for admin-only
 * markers: portal route segments, admin component names, portal UI
 * strings and admin-only server-function names. Any hit fails closed.
 *
 * Markers are deliberately distinctive strings that never occur in
 * legitimate public code (verified against the source tree when this
 * list was built: e.g. `/admin/verifications` is NOT a marker because
 * verification mail links there, and `amIAdmin` is NOT a marker because
 * the public shell legitimately asks whether the member is an admin).
 * Adding a new admin surface means adding its marker here; the
 * source-level boundary test (src/test/admin-import-boundary.test.ts)
 * is the other half of the contract.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

export type BundleMode = "public" | "admin";

export type BundleMarker = { marker: string; category: string };

const m = (category: string, markers: string[]): BundleMarker[] =>
  markers.map((marker) => ({ marker, category }));

/** Admin-only strings that must never appear in a public (rout.be) bundle. */
export const PUBLIC_FORBIDDEN_MARKERS: readonly BundleMarker[] = [
  ...m("admin-route", [
    "/admin/console",
    "/admin/members",
    "/admin/oauth-apps",
    "/admin/custom-badges",
    "/admin/gift-cards",
    "/admin/workspaces",
    "/admin/integrations",
    "/admin/webhooks",
    "/admin/subdomains",
    "/admin/mandates",
    "/admin/recovery",
    "api_.admin",
    "/api/admin/mail-check",
  ]),
  ...m("admin-component", [
    "AdminAppShell",
    "AdminFrame",
    "AdminPortalNav",
    "AdminOverviewPanel",
    "AdminUserTable",
    "AdminAccessPanel",
    "AdminAnalyticsSummary",
    "AdminSettings",
    "AdminVipPanel",
    "ControlCenterUI",
    "DeliveryMonitorPanel",
    "EmailFlowTester",
    "EnvHealthPanel",
    "NewsletterSyncPanel",
    "PromoInvitePanel",
    "ShowcaseAdminPanel",
    "AdminCommandCenter",
    "AdminSepaReview",
    "AdminWebhooks",
    "AdminGiftCards",
    "AdminInfrastructure",
    "AdminVerificationRequests",
    "components/admin/",
    "imported-pages/Admin",
  ]),
  ...m("admin-ui-string", [
    "Dit beheerportaal is alleen voor beheerders",
    "Beheerrechten controleren",
    "Mission control",
    "Moderatie & bulk",
    "Betaalde verificaties",
  ]),
  ...m("admin-server-fn", [
    // src/lib/admin.functions.ts (only amIAdmin is public-safe, split out)
    "bulkGrantVipToUsers",
    "bulkModerateUsers",
    "cleanseProfileContent",
    "exportInboundPayments",
    "listVipGrants",
    "revokeVipGrant",
    "adminOverview",
    "suspendProfile",
    "banUser",
    // src/lib/admin-platform.functions.ts
    "adminListPlatformFeatures",
    "adminSetPlatformFeature",
    "adminActOnWorkspace",
    "adminSearchHandles",
    // src/lib/wallet/card-admin.functions.ts
    "createCardBatchFn",
    "exportCardBatchFn",
    "registerCardStationFn",
    "importCardManifestFn",
    // Admin handlers that used to share a file with a public handler
    "adminCreateClaimLink",
    "adminListClaimLinks",
    "adminListCustomBadges",
    "adminCreateCustomBadge",
    "adminListRootClaims",
    "adminPromoteRootClaim",
    "adminListTrustReviews",
    "adminDecideTrustEvidence",
    "savePricingSettings",
    "getBunqApiHealth",
    "listWebhookEvents",
    "saveShowcaseHandles",
    "listAppVerificationRequests",
    "reviewAppVerificationRequest",
    "claimFirstAdmin",
    "sendTestEmail",
  ]),
  ...m("admin-module", [
    "admin.functions",
    "admin-platform.functions",
    "card-admin.functions",
    "admin-members.functions",
    "fetchAuditLog",
    "overrideUserProfile",
    "admin-ops.functions",
    "admin-control.functions",
  ]),
];

/** Public-only strings that must never appear in an admin (rout.dlp.li) bundle. */
export const ADMIN_FORBIDDEN_MARKERS: readonly BundleMarker[] = [
  // Not "/api/public/cron": the shared fetch-metadata allowlist names
  // that prefix in both builds. Route-file/handler markers only.
  ...m("cron-route", ["api_.public.cron", "cleanup-assets", "purge-altcha"]),
];

export function markersFor(mode: BundleMode): readonly BundleMarker[] {
  return mode === "public" ? PUBLIC_FORBIDDEN_MARKERS : ADMIN_FORBIDDEN_MARKERS;
}

export type BundleFinding = { file: string; marker: string; category: string };
export type BundleScan = { filesScanned: number; bytesScanned: number; findings: BundleFinding[] };

function* walk(dir: string): Generator<string> {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(path);
    else if (entry.isFile()) yield path;
  }
}

/**
 * Scan a built bundle directory. Throws (fail closed) when the directory
 * is missing, empty, or contains no JavaScript: a gate that scans
 * nothing must never report success.
 */
export function scanBundle(distDir: string, mode: BundleMode): BundleScan {
  const stat = statSync(distDir); // throws when missing: fail closed
  if (!stat.isDirectory()) throw new Error(`bundle leak gate: ${distDir} is not a directory`);
  const markers = markersFor(mode);
  const findings: BundleFinding[] = [];
  let filesScanned = 0;
  let bytesScanned = 0;
  let jsFiles = 0;
  for (const path of walk(distDir)) {
    const file = relative(distDir, path);
    // latin1 keeps a 1:1 byte->char mapping, so ASCII markers are found
    // in minified JS, HTML, JSON and source maps alike.
    const text = readFileSync(path, "latin1");
    filesScanned += 1;
    bytesScanned += text.length;
    if (/\.(?:mjs|cjs|js)$/.test(file)) jsFiles += 1;
    for (const { marker, category } of markers) {
      if (file.includes(marker) || text.includes(marker)) findings.push({ file, marker, category });
    }
  }
  if (filesScanned === 0 || jsFiles === 0 || bytesScanned === 0) {
    throw new Error(
      `bundle leak gate: refusing to pass an empty bundle (${filesScanned} files, ${jsFiles} js, ${bytesScanned} bytes in ${distDir})`,
    );
  }
  return { filesScanned, bytesScanned, findings };
}
