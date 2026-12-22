/**
 * Replay every db/ migration (baseline + 0111..0337, runner order,
 * definer guard inside each migration transaction) onto one empty
 * throwaway PG18 container. Used by ci_harness.py for BOTH sides of
 * the Neon-exit proof, so publisher and subscriber carry the real
 * rout 0337 schema — all tables, RLS state and exactly 603 SECURITY
 * DEFINER functions — instead of a synthetic stand-in schema.
 *
 * Connection material arrives by environment only (CI throwaway):
 *   EXIT_REPLAY_URL       postgresql://postgres:<pw>@localhost:<port>/rout
 *   EXIT_TLS_CA_FILE      OpenBao PKI CA (verify-full)
 *   EXIT_TLS_CERT_FILE    client certificate, CN=postgres
 *   EXIT_TLS_KEY_FILE     its key
 * Nothing is printed except counts; no connection string, password
 * or driver message ever reaches the log.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import postgres from "postgres";
import { listMigrationFiles, planMigrations } from "../../scripts/migration-plan";
import { guardedMigration, migrationDefinerGuardSql } from "../../scripts/security-definer-policy";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

function fail(code: string): never {
  console.error(`FAIL replay_${code}`);
  process.exit(1);
}

const url = process.env["EXIT_REPLAY_URL"]?.trim();
const caFile = process.env["EXIT_TLS_CA_FILE"]?.trim();
const certFile = process.env["EXIT_TLS_CERT_FILE"]?.trim();
const keyFile = process.env["EXIT_TLS_KEY_FILE"]?.trim();
if (!url || !caFile || !certFile || !keyFile) fail("env_missing");

const owner = postgres(url, {
  ssl: {
    ca: readFileSync(caFile, "utf8"),
    cert: readFileSync(certFile, "utf8"),
    key: readFileSync(keyFile, "utf8"),
    servername: "localhost",
    rejectUnauthorized: true,
  },
  max: 1,
  prepare: false,
  onnotice: () => {},
  connect_timeout: 15,
});

try {
  const [{ version }] = await owner<{ version: string }[]>`select version() as version`;
  if (!/PostgreSQL 18\./.test(version)) fail("not_pg18");
  const [{ ssl_on }] = await owner<{ ssl_on: boolean }[]>`
    select ssl as ssl_on from pg_stat_ssl where pid = pg_backend_pid()`;
  if (ssl_on !== true) fail("tls_session_missing");

  const dir = join(ROOT, "db");
  let applied = 0;
  let last = "";
  for (const step of planMigrations(listMigrationFiles(dir), new Set())) {
    if (step.action !== "run") continue;
    const body = readFileSync(join(dir, step.file), "utf8");
    await owner.begin(async (tx) => {
      await tx.unsafe(body);
      if (guardedMigration(step.file)) {
        await tx.unsafe(migrationDefinerGuardSql(step.file));
      }
    });
    applied++;
    last = step.file;
  }
  if (!last.startsWith("0337_")) fail(`last_migration_${last || "none"}`);
  console.log(`replay_ok applied=${applied} last=${last}`);
} catch (error) {
  // Fixed code only: driver messages can carry connection detail.
  console.error(`FAIL replay_failed ${error instanceof Error ? error.name : "unknown"}`);
  process.exit(1);
} finally {
  await owner.end({ timeout: 5 }).catch(() => undefined);
}
