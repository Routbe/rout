/**
 * Turns the settled results of the daily cleanup into one honest HTTP answer.
 * Every task runs on its own; when any task fails the whole run answers 500, so
 * monitoring sees a missed purge. Failures carry only a fixed code per task:
 * no error message, stack or row data ever reaches the response or the log.
 */
export type CleanupTask =
  | "assets"
  | "sharedFiles"
  | "altcha"
  | "securityCodes"
  | "dns"
  | "qaPrivacy"
  | "organisationTrust"
  | "indexNow";

export type TaskFailure = { ok: false; code: string };

const failureCode = (task: CleanupTask) =>
  `${task.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`)}_failed`;

/** Error class name only (e.g. "TypeError"); never the message, which may hold data. */
function errorKind(reason: unknown): string {
  const name = reason instanceof Error ? reason.name : typeof reason;
  return /^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(name) ? name : "Error";
}

export function cleanupReport(
  results: Record<CleanupTask, PromiseSettledResult<unknown>>,
  log: (msg: string, meta: Record<string, string>) => void = (m, meta) => console.error(m, meta),
): { status: number; body: Record<string, unknown> } {
  const body: Record<string, unknown> = {};
  const failed: string[] = [];
  for (const [task, r] of Object.entries(results) as [CleanupTask, PromiseSettledResult<unknown>][]) {
    if (r.status === "fulfilled") {
      body[task] = r.value;
      continue;
    }
    const code = failureCode(task);
    failed.push(code);
    body[task] = { ok: false, code } satisfies TaskFailure;
    log("[cron] cleanup task failed", { task, code, kind: errorKind(r.reason) });
  }
  body["ok"] = failed.length === 0;
  if (failed.length) body["failed"] = failed;
  return { status: failed.length ? 500 : 200, body };
}
