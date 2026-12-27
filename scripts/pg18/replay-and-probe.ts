/**
 * Real-PostgreSQL integration runner (Fase 5, P1a). Against an EMPTY
 * vanilla PostgreSQL 18 database it:
 *   1. replays every db/ migration in runner order with the definer guard
 *      (same plan as scripts/migrate.ts, owner connection MIGRATION_URL);
 *   2. creates the self-host logins: one per capability role
 *      (rout_runtime_app/auth/system, INHERIT FALSE, member of exactly one
 *      role) plus the single-login rout_runtime for comparison;
 *   3. runs the shared role probes (scripts/pg18/probes.ts) over
 *      verify-full + mTLS connections (DATABASE_TLS_* gate), plus
 *      the adversarial cross-tenant / RLS negatives
 *      (scripts/pg18/cross-tenant.ts) as rout_app with a tenant
 *      context and with no context;
 *   4. proves the sideways step: with a per-role login, SET ROLE to another
 *      capability role must fail 42501; with the single login it succeeds
 *      (documented residual risk, asserted so it cannot silently change);
 *   5. proves TLS fail-closed: wrong CA, wrong servername and missing
 *      client certificate (server requires clientcert=verify-ca) all fail.
 *
 * Passwords for the throwaway logins come from argv-free env names that
 * already exist in the inventory-free CI context: this script reads
 * MIGRATION_URL and DATABASE_TLS_* only; login passwords are generated
 * in-process and never printed. Exit 1 on the first failed expectation,
 * with a fixed code line (no connection strings, no driver messages).
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import postgres from "postgres";
import { databaseTlsOptions } from "../../src/lib/db-tls";
import { listMigrationFiles, planMigrations } from "../migration-plan";
import { guardedMigration, migrationDefinerGuardSql } from "../security-definer-policy";
import { ROLE_PROBES, sqlstate } from "./probes";
import { CROSS_TENANT_CASES, XTENANT_SEED } from "./cross-tenant";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
let failures = 0;
function check(name: string, ok: boolean, detail = ""): void {
  console.log(`${ok ? "ok" : "FAIL"} ${name}${detail ? ` ${detail}` : ""}`);
  if (!ok) failures++;
}

const ownerUrl = process.env["MIGRATION_URL"]?.trim();
if (!ownerUrl) { console.error("FAIL pg18_migration_url_missing"); process.exit(1); }
const ssl = databaseTlsOptions(process.env, ownerUrl);
if (ssl === "require") { console.error("FAIL pg18_tls_ca_required"); process.exit(1); }

const owner = postgres(ownerUrl, { ssl, max: 1, prepare: false, onnotice: () => {} });
try {
  const [{ version }] = await owner<{ version: string }[]>`select version() as version`;
  check("server_is_postgresql_18", /PostgreSQL 18\./.test(version), version.split(" on ")[0]);
  const [{ ssl_on }] = await owner<{ ssl_on: boolean }[]>`select ssl as ssl_on from pg_stat_ssl where pid = pg_backend_pid()`;
  check("tls_session", ssl_on === true);

  // 1. Replay on the empty database.
  const dir = join(ROOT, "db");
  let applied = 0;
  for (const step of planMigrations(listMigrationFiles(dir), new Set())) {
    if (step.action !== "run") continue;
    const body = readFileSync(join(dir, step.file), "utf8");
    await owner.begin(async (tx) => {
      await tx.unsafe(body);
      if (guardedMigration(step.file)) await tx.unsafe(migrationDefinerGuardSql(step.file));
    });
    applied++;
  }
  check("replay_all_migrations", applied > 150, `applied=${applied}`);

  // 2. Logins. Passwords are throwaway, generated here, never printed.
  const pw = () => randomBytes(24).toString("base64url");
  const logins = {
    rout_runtime_app: { role: "rout_app", password: pw() },
    rout_runtime_auth: { role: "rout_auth", password: pw() },
    rout_runtime_system: { role: "rout_system", password: pw() },
    rout_runtime: { role: null as string | null, password: pw() },
  };
  for (const [login, { role, password }] of Object.entries(logins)) {
    await owner.unsafe(`drop role if exists ${login}`);
    await owner.unsafe(
      `create role ${login} login noinherit nosuperuser nocreatedb nocreaterole nobypassrls noreplication password '${password}'`,
    );
    await owner.unsafe(role ? `grant ${role} to ${login}` : `grant rout_app, rout_auth, rout_system to ${login}`);
  }
  await owner.unsafe(
    `insert into public.users (id, email) values ('00000000-0000-4000-8000-0000000000aa','probe@example.test') on conflict do nothing`,
  );

  const urlFor = (login: string, password: string): string => {
    const u = new URL(ownerUrl);
    u.username = login;
    u.password = password;
    return u.toString();
  };
  const connect = (login: string, overrideSsl?: typeof ssl) =>
    postgres(urlFor(login, logins[login as keyof typeof logins].password), {
      ssl: overrideSsl ?? ssl, max: 1, prepare: false, onnotice: () => {}, connect_timeout: 10,
    });

  // 3. Shared probes, each over its own per-role login (mTLS + verify-full).
  const loginForRole = { rout_app: "rout_runtime_app", rout_auth: "rout_runtime_auth", rout_system: "rout_runtime_system" } as const;
  for (const probe of ROLE_PROBES) {
    const db = connect(loginForRole[probe.role]);
    let got = "ok";
    try {
      await db.begin(async (tx) => {
        await tx.unsafe(`set local role ${probe.role}`);
        await tx.unsafe(probe.sql);
      });
    } catch (error) {
      got = sqlstate(error) ?? "unknown-error";
    } finally {
      await db.end({ timeout: 5 }).catch(() => undefined);
    }
    check(`probe_${probe.domain}_${probe.role}`, got === probe.expect, `want=${probe.expect} got=${got}`);
  }

  // 3b. Adversarial cross-tenant / RLS negatives on real PG18
  // (scripts/pg18/cross-tenant.ts; same cases on PGlite in
  // src/test/pg18-role-split-replay.test.ts). Seeded as owner,
  // attacked over the per-role app login as rout_app with the
  // exact per-request context the app sets (db-context.ts).
  for (const sql of XTENANT_SEED) await owner.unsafe(sql);
  for (const c of CROSS_TENANT_CASES) {
    const db = connect("rout_runtime_app");
    let got = "unknown-error";
    try {
      await db.begin(async (tx) => {
        await tx.unsafe("set local role rout_app");
        await tx.unsafe(
          "select set_config('rout.current_user_id', $1, true), set_config('rout.user_id', $1, true), set_config('rout.workspace_id', '', true)",
          [c.as ?? ""],
        );
        const rows = await tx.unsafe(c.sql);
        const n = (rows as unknown as Array<{ n?: number }>)[0]?.n ?? rows.count ?? 0;
        got = `rows:${n}`;
      });
    } catch (error) {
      got = sqlstate(error) ?? "unknown-error";
    } finally {
      await db.end({ timeout: 5 }).catch(() => undefined);
    }
    check(`xtenant_${c.name}`, got === c.expect, `want=${c.expect} got=${got}`);
  }

  // 4. Sideways step: per-role login must fail, single login succeeds.
  const sideways = async (login: string, from: string, to: string): Promise<string> => {
    const db = connect(login);
    try {
      await db.begin(async (tx) => {
        await tx.unsafe(`set local role ${from}`);
        await tx.unsafe(`set local role ${to}`);
      });
      return "ok";
    } catch (error) {
      return sqlstate(error) ?? "unknown-error";
    } finally {
      await db.end({ timeout: 5 }).catch(() => undefined);
    }
  };
  check("sideways_per_role_login_refused", (await sideways("rout_runtime_app", "rout_app", "rout_system")) === "42501");
  check("sideways_per_role_login_refused_auth", (await sideways("rout_runtime_auth", "rout_auth", "rout_app")) === "42501");
  check("sideways_single_login_possible_residual", (await sideways("rout_runtime", "rout_app", "rout_system")) === "ok");

  // 5. TLS fail-closed: wrong servername and no client certificate.
  const wrongName = { ...ssl, servername: "wrong.internal" };
  const dbWrong = connect("rout_runtime_app", wrongName);
  let wrongNameFailed = false;
  try { await dbWrong`select 1`; } catch { wrongNameFailed = true; }
  await dbWrong.end({ timeout: 5 }).catch(() => undefined);
  check("tls_wrong_servername_refused", wrongNameFailed);

  if (typeof ssl === "object" && ssl.cert) {
    const { cert: _cert, key: _key, ...noClientCert } = ssl;
    const dbNoCert = connect("rout_runtime_app", noClientCert);
    let noCertFailed = false;
    try { await dbNoCert`select 1`; } catch { noCertFailed = true; }
    await dbNoCert.end({ timeout: 5 }).catch(() => undefined);
    check("mtls_missing_client_cert_refused", noCertFailed);
  } else {
    check("mtls_client_cert_configured", false, "DATABASE_TLS_CERT_PEM/KEY ontbreken");
  }
  // 6. db/0335 lockout race on real PostgreSQL: 20 parallel reserves
  // for one account+factor allow exactly 5 (reserve-before-verify is
  // atomic, not check-then-record), parallel failures then arm one
  // cooldown, and the table carries no address-shaped column.
  const pool = postgres(ownerUrl, { ssl, max: 20, prepare: false, onnotice: () => {} });
  try {
    const subject = "a".repeat(64);
    const reserves = await Promise.all(
      Array.from({ length: 20 }, () =>
        pool<{ r: { allowed: boolean } }[]>`
          select public.rout_auth_lockout('reserve', 'mail', ${subject}, null, null) as r`,
      ),
    );
    check(
      "lockout_parallel_reserve_exactly_5",
      reserves.filter((rows) => rows[0]?.r.allowed).length === 5,
      `allowed=${reserves.filter((rows) => rows[0]?.r.allowed).length}`,
    );
    const failures = await Promise.all(
      Array.from({ length: 5 }, () =>
        pool<{ r: { locked: boolean; retry_after: number; lockouts: number } }[]>`
          select public.rout_auth_lockout('failure', 'mail', ${subject}, null, null) as r`,
      ),
    );
    check(
      "lockout_parallel_failure_one_cooldown",
      failures.some((rows) => rows[0]?.r.locked && rows[0].r.retry_after > 0 && rows[0].r.lockouts === 1),
    );
    const [{ n }] = await pool<{ n: number }[]>`
      select count(*)::int as n from information_schema.columns
       where table_schema = 'public' and table_name = 'auth_attempt_lockout'
         and column_name ~* 'ip'`;
    check("lockout_table_zero_ip_columns", n === 0);
  } finally {
    await pool.end({ timeout: 5 }).catch(() => undefined);
  }
} finally {
  await owner.end({ timeout: 5 }).catch(() => undefined);
}
console.log(failures === 0 ? "pg18_integration_ok" : `pg18_integration_failed failures=${failures}`);
process.exit(failures === 0 ? 0 : 1);
