/**
 * Self-host cron runner: runs ONE scheduled job by name against the
 * internal app address, the same authenticated HTTP route Vercel Cron
 * calls. Invoked by deploy/systemd/rout-cron@.service (one timer per job,
 * schedule in scripts/cron-schedule.ts).
 *
 *   bun scripts/cron-runner.ts deliver-webhooks
 *
 * Overlap lock: an atomic lock directory per job under CRON_LOCK_DIR
 * (default /tmp); a second concurrent run exits 2 without calling the
 * route. The systemd unit also sets a timeout, and this runner enforces
 * the per-job timeout itself. Exit codes: 0 ok, 1 job failed/unconfigured,
 * 2 already running, 3 unknown job. Output is one fixed code line; the
 * secret travels in the Authorization header only, never the URL or logs.
 */
import { mkdirSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import { cronJob } from "./cron-schedule";

export async function runCronJob(
  name: string,
  env: Record<string, string | undefined>,
  send: typeof fetch = fetch,
): Promise<number> {
  const job = cronJob(name);
  if (!job) return 3;
  const secret = env["CRON_SECRET"];
  if (!secret || secret.length < 32) return 1;
  let origin: URL;
  try {
    origin = new URL(env["CLEANUP_ORIGIN"] ?? "http://app:3000");
  } catch {
    return 1;
  }
  if (origin.username || origin.password || origin.search || origin.hash || origin.pathname !== "/") return 1;
  if (origin.protocol !== "https:" && !(origin.protocol === "http:" && ["app", "127.0.0.1", "localhost"].includes(origin.hostname))) return 1;

  const lockDir = join(env["CRON_LOCK_DIR"] ?? "/tmp", `rout-cron-${job.name}.lock`);
  try {
    mkdirSync(lockDir);
  } catch {
    return 2;
  }
  try {
    const response = await send(new URL(`/api/public/cron/${job.name}`, origin), {
      method: "POST",
      headers: { authorization: `Bearer ${secret}` },
      redirect: "manual",
      signal: AbortSignal.timeout(job.timeoutSec * 1000),
    });
    if (response.status !== 200) return 1;
    const body = (await response.json().catch(() => null)) as { ok?: unknown } | null;
    // Some jobs answer { ok: true }, others a bare report object; a 200
    // with ok === false is a failure, a 200 without ok is accepted.
    return body && body.ok === false ? 1 : 0;
  } catch {
    return 1;
  } finally {
    try { rmdirSync(lockDir); } catch { /* lock already gone */ }
  }
}

if ((import.meta as ImportMeta & { main?: boolean }).main) {
  const name = process.argv[2] ?? "";
  const code = await runCronJob(name, process.env);
  console.log(code === 0 ? `cron_ok ${name}` : `cron_failed ${name} exit=${code}`);
  process.exitCode = code;
}
