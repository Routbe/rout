/**
 * Applies db/NN_*.sql in order with the OWNER connection (MIGRATION_URL).
 * Each file runs once, inside a transaction, tracked in public.schema_migrations.
 *
 *   bun scripts/migrate.ts                  apply pending files
 *   bun scripts/migrate.ts --baseline=52    mark 00..52 as applied without running
 *   bun scripts/migrate.ts --dry-run        list pending files
 *
 * From 0255 on every file is linted and, inside its own transaction, followed by
 * the SECURITY DEFINER guard (scripts/security-definer-policy.ts): a function
 * without search_path = pg_catalog rolls the migration back.
 *
 * Refuses to run without MIGRATION_URL or when it equals DATABASE_URL (the
 * runtime role must never be used for DDL, and vice versa).
 */
import postgres from "postgres";
import { databaseTlsOptions } from "@/shared/platform/db-tls";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checksumDrift, checksumOf, listMigrationFiles, migrationNumber, planMigrations } from "./migration-plan";
import { migrationDefinerGuardSql, migrationDefinerViolations, guardedMigration } from "./security-definer-policy";

const url = process.env["MIGRATION_URL"];
if (!url) {
  console.error("MIGRATION_URL ontbreekt (owner-verbinding, direct endpoint).");
  process.exit(1);
}
if (process.env["DATABASE_URL"] && process.env["DATABASE_URL"] === url) {
  console.error("MIGRATION_URL is gelijk aan DATABASE_URL — gebruik de owner-rol voor migraties en rout_app voor de app.");
  process.exit(1);
}

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const baseline = Number(args.find((a) => a.startsWith("--baseline="))?.split("=")[1] ?? NaN);

const dir = join(import.meta.dir, "..", "db");
const files = listMigrationFiles(dir);
// Vanilla PostgreSQL wire protocol (no vendor proxy/websocket): the same
// runner works against Neon today and a self-hosted PostgreSQL 18 at
// cutover. TLS policy is the shared gate: ssl "require" while
// DATABASE_TLS_* is unset, verify-full + optional mTLS once configured.
const pool = postgres(url, {
  ssl: databaseTlsOptions(process.env, url),
  max: 1,
  prepare: false,
  onnotice: () => {},
});
const query = async <T extends Record<string, unknown>>(text: string, params: unknown[] = []): Promise<{ rows: T[] }> => ({
  rows: [...(await pool.unsafe(text, params as never[]))] as T[],
});

try {
  await query(`create table if not exists public.schema_migrations (
    filename text primary key, checksum text not null, applied_at timestamptz not null default now())`);
  await query(`revoke all on public.schema_migrations from rout_app`).catch(() => undefined);
  const done = new Map(
    (await query<{ filename: string; checksum: string }>(`select filename, checksum from public.schema_migrations`)).rows.map(
      (r) => [r.filename, r.checksum],
    ),
  );

  const current = new Map(files.map((f) => [f, checksumOf(readFileSync(join(dir, f), "utf8"))]));
  for (const file of checksumDrift([...done].map(([filename, checksum]) => ({ filename, checksum })), current)) {
    console.warn(`! ${file} is gewijzigd na toepassen (niet opnieuw gedraaid).`);
  }
  const record = (file: string) =>
    query(`insert into public.schema_migrations (filename, checksum) values ($1, $2)`, [file, current.get(file)!]);

  for (const { file, action } of planMigrations(files, new Set(done.keys()))) {
    if (Number.isFinite(baseline) && migrationNumber(file) <= baseline) {
      if (!dryRun) await record(file);
      console.log(`= baseline ${file}`);
      continue;
    }
    if (dryRun) {
      console.log(`… ${action === "run" ? "pending" : "record "} ${file}`);
      continue;
    }
    if (action === "record") {
      await record(file);
      console.log(`= ${file} (recorded, covered by baseline)`);
      continue;
    }
    const body = readFileSync(join(dir, file), "utf8");
    const lint = guardedMigration(file) ? migrationDefinerViolations(file, body) : [];
    if (lint.length > 0) {
      console.error(`✗ ${file}: ${lint.join("; ")}`);
      process.exitCode = 1;
      break;
    }
    try {
      await pool.begin(async (tx) => {
        await tx.unsafe(body);
        if (guardedMigration(file)) await tx.unsafe(migrationDefinerGuardSql(file));
        await tx.unsafe(`insert into public.schema_migrations (filename, checksum) values ($1, $2)`, [file, current.get(file)!]);
      });
      console.log(`✓ ${file}`);
    } catch (error) {
      console.error(`✗ ${file}: ${error instanceof Error ? error.message : error}`);
      process.exitCode = 1;
      break;
    }
  }
} finally {
  await pool.end({ timeout: 5 });
}
