/**
 * Out-of-band audit anchor worker (CEILING-4): anchors the Postgres
 * audit chain head + per-user disclosure-heads root into the C2SP
 * tlog-tiles transparency log. Run periodically (systemd timer in
 * Phase 5, cron until then), never in the request path:
 *
 *   bun scripts/audit-anchor-worker.ts [--day YYYY-MM-DD]
 *
 * Fail-closed: without ROUT_TLOG_APPEND_URL (https endpoint of the log's
 * append API) or a database, it exits non-zero and records nothing as
 * anchored. Until the log's entry allowlist gains `audit-chain-head`,
 * the append is refused by the log and this worker reports that plainly
 * instead of anchoring a mislabeled entry.
 */
import { runAuditAnchor, type TlogAppendPort } from "../src/lib/zkdb/anchor";
import { zkDb } from "../src/lib/zkdb/db.server";

const dayArg = process.argv.indexOf("--day");
const day =
  dayArg >= 0 && process.argv[dayArg + 1]
    ? process.argv[dayArg + 1]!
    : new Date(Date.now() - 86_400_000).toISOString().slice(0, 10);

const appendUrl = process.env["ROUT_TLOG_APPEND_URL"]?.trim();
if (!appendUrl) {
  console.error("[audit-anchor] ROUT_TLOG_APPEND_URL missing; nothing anchored");
  process.exit(1);
}
const parsed = new URL(appendUrl);
if (parsed.protocol !== "https:" && parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1") {
  console.error("[audit-anchor] ROUT_TLOG_APPEND_URL must be https");
  process.exit(1);
}

const tlog: TlogAppendPort = {
  async append(entry) {
    const res = await fetch(appendUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ entry: Buffer.from(entry).toString("base64") }),
      signal: AbortSignal.timeout(15_000),
      redirect: "error",
    });
    if (!res.ok) throw new Error(`tlog append refused (${res.status})`);
    const body = (await res.json()) as { index?: unknown };
    if (!Number.isSafeInteger(body.index)) throw new Error("tlog append returned no index");
    return { index: body.index as number };
  },
};

const result = await runAuditAnchor(zkDb, tlog, day);
console.log(JSON.stringify({ type: "rout.audit.anchor", day, ...result }));
