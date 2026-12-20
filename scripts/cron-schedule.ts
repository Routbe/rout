/**
 * The reviewed schedule for every /api/public/cron/* job (zero-Vercel P1b).
 *
 * Until now only cleanup-assets was scheduled anywhere (vercel.json, one
 * Hobby slot); the other fourteen routes depended on undocumented external
 * triggers. This table is the single source: scripts/cron-runner.ts runs a
 * job by name, deploy/systemd/rout-cron-<job>.timer carries the same
 * OnCalendar, and src/test/cron-schedule.test.ts fails when a route file,
 * a schedule row or a timer file is missing — drift cannot silently
 * unschedule a purge again.
 *
 * Times are UTC (systemd timers pin TimeZone=UTC). Cadence rationale:
 * webhook delivery and transfer scanning are latency-sensitive (minutes);
 * availability/DNS/social sync hourly; retention purges and checkpoints
 * daily in the quiet window, staggered so they never pile up.
 */
export type CronJob = {
  name: string;
  /** systemd OnCalendar expression (UTC). */
  onCalendar: string;
  /** Hard per-run timeout for the runner, seconds. */
  timeoutSec: number;
  purpose: string;
};

export const CRON_JOBS: CronJob[] = [
  { name: "deliver-webhooks", onCalendar: "*:0/5", timeoutSec: 240, purpose: "Deliver queued signed webhooks with retries" },
  { name: "scan-transfers", onCalendar: "*:0/10", timeoutSec: 300, purpose: "Scan VP transfers" },
  { name: "availability", onCalendar: "hourly", timeoutSec: 600, purpose: "Recompute booking availability" },
  { name: "audit-outbox-relay", onCalendar: "*:0/5", timeoutSec: 120, purpose: "Drain transactional audit outbox into hash chain" },
  { name: "check-dns", onCalendar: "hourly", timeoutSec: 600, purpose: "Verify custom domains" },
  { name: "sync-socials", onCalendar: "hourly", timeoutSec: 600, purpose: "Refresh integration reach" },
  { name: "sync-followers", onCalendar: "*-*-* 01,07,13,19:15:00", timeoutSec: 900, purpose: "Refresh follower counts" },
  { name: "cleanup-assets", onCalendar: "*-*-* 03:00:00", timeoutSec: 900, purpose: "Expired assets/shared files, ALTCHA rows, security codes, DNS check" },
  { name: "audit-checkpoint", onCalendar: "*-*-* 03:20:00", timeoutSec: 300, purpose: "Sign the audit hash-chain head (daily)" },
  { name: "attestation-sweep", onCalendar: "*-*-* 03:30:00", timeoutSec: 600, purpose: "Attestation sweep" },
  { name: "purge-altcha", onCalendar: "*-*-* 03:40:00", timeoutSec: 300, purpose: "Enforce ALTCHA retention" },
  { name: "purge-shared-files", onCalendar: "*-*-* 03:50:00", timeoutSec: 900, purpose: "Enforce shared-file retention" },
  { name: "purge-agent-workspaces", onCalendar: "*-*-* 04:00:00", timeoutSec: 600, purpose: "Purge unclaimed agent workspaces" },
  { name: "purge-accounts", onCalendar: "*-*-* 04:10:00", timeoutSec: 900, purpose: "Enforce account retention" },
  { name: "sunset-scrubber", onCalendar: "*-*-* 04:20:00", timeoutSec: 900, purpose: "Scrub data past its sunset" },
  { name: "secureshield-billing", onCalendar: "*-*-* 04:30:00", timeoutSec: 600, purpose: "SecureShield billing run" },
];

export function cronJob(name: string): CronJob | undefined {
  return CRON_JOBS.find((j) => j.name === name);
}
