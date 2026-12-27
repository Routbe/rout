// @vitest-environment node
/**
 * Fase 5 / P1a: full offline replay of db/ (baseline through the current
 * CODE_SCHEMA_LEVEL) with the ROUT_DB_ROLE_SPLIT=1 role model, then the
 * shared role-separation probes (scripts/pg18/probes.ts). The same probes
 * run against a real PostgreSQL 18 with internal-CA verify-full + mTLS in
 * .github/workflows/pg18-integration.yml; this PGlite run keeps them in
 * every CI test pass without a database service. Never touches Neon.
 */
import type { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { replayDb } from "../../scripts/formal-rls/replay";
import { ROLE_PROBES, sqlstate } from "../../scripts/pg18/probes";
import { CROSS_TENANT_CASES, XTENANT_SEED } from "../../scripts/pg18/cross-tenant";
import { contextStatements } from "@/lib/db-context";
import { CODE_SCHEMA_LEVEL } from "@/lib/schema-version";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  // Self-host runtime login model (db/0309): one login, member of the three
  // capability roles, INHERIT FALSE so no privilege is ambient.
  await db.exec(`
    create role rout_runtime login noinherit nosuperuser nocreatedb nocreaterole nobypassrls noreplication;
    grant rout_app, rout_auth, rout_system to rout_runtime;
    insert into public.users (id, email)
      values ('00000000-0000-4000-8000-0000000000aa', 'probe@example.test')
      on conflict do nothing;
  `);
}, 600_000);
afterAll(async () => { await db?.close(); });

async function probe(role: string, sql: string): Promise<string> {
  await db.exec(`begin; set local role ${role};`);
  try {
    await db.query(sql);
    await db.exec("commit;");
    return "ok";
  } catch (error) {
    await db.exec("rollback;");
    return sqlstate(error) ?? "unknown-error";
  }
}

describe("vanilla replay + role split", () => {
  it("replays every migration and lands the three capability roles unprivileged", async () => {
    const rows = (await db.query<{ rolname: string; rolcanlogin: boolean; rolinherit: boolean; rolbypassrls: boolean; rolsuper: boolean }>(
      `select rolname, rolcanlogin, rolinherit, rolbypassrls, rolsuper from pg_roles
        where rolname in ('rout_app','rout_auth','rout_system') order by rolname`,
    )).rows;
    expect(rows.map((r) => r.rolname)).toEqual(["rout_app", "rout_auth", "rout_system"]);
    for (const r of rows) {
      expect(r.rolcanlogin).toBe(false);
      expect(r.rolbypassrls).toBe(false);
      expect(r.rolsuper).toBe(false);
    }
    // rout_auth/rout_system are NOINHERIT (db/0309); rout_app predates them.
    expect(rows.find((r) => r.rolname === "rout_auth")!.rolinherit).toBe(false);
    expect(rows.find((r) => r.rolname === "rout_system")!.rolinherit).toBe(false);
    expect(Number(CODE_SCHEMA_LEVEL)).toBeGreaterThanOrEqual(320);
  });

  it("rout_auth reaches only neon_auth, rout_system reaches no table directly", async () => {
    const counts = (await db.query<{ role: string; schema: string; n: number }>(
      `select r.rolname as role, n.nspname as schema, count(*)::int as n
         from pg_roles r
         join pg_class c on c.relkind in ('r','p')
         join pg_namespace n on n.oid = c.relnamespace
        where r.rolname in ('rout_auth','rout_system')
          and n.nspname in ('public','neon_auth','vault_enclave')
          and has_table_privilege(r.rolname, c.oid, 'SELECT')
        group by 1, 2 order by 1, 2`,
    )).rows;
    expect(counts).toEqual([{ role: "rout_auth", schema: "neon_auth", n: 6 }]);
  });

  it("audit: a plain DELETE as rout_app removes no audit row (RLS purge policy)", async () => {
    await db.exec("begin; set local role rout_app;");
    await db.query(`select public.rout_audit_write('probe','x',null,null,null,'{}'::jsonb)`);
    await db.exec("commit;");
    const before = (await db.query<{ n: number }>("select count(*)::int as n from public.security_audit_logs")).rows[0]!.n;
    expect(before).toBeGreaterThan(0);
    expect(await probe("rout_app", "delete from public.security_audit_logs")).toBe("ok");
    const after = (await db.query<{ n: number }>("select count(*)::int as n from public.security_audit_logs")).rows[0]!.n;
    expect(after).toBe(before);
  });

  for (const p of ROLE_PROBES) {
    it(`${p.domain}: ${p.role} — ${p.note}`, async () => {
      expect(await probe(p.role, p.sql)).toBe(p.expect);
    });
  }
});

// Adversarial cross-tenant / RLS negatives on the full current
// replay (scripts/pg18/cross-tenant.ts; same cases on real PG18 in
// replay-and-probe.ts). Seeded as owner, attacked as rout_app with
// the exact per-request context the app sets.
describe("cross-tenant RLS negatives (full replay)", () => {
  beforeAll(async () => {
    for (const sql of XTENANT_SEED) await db.query(sql);
  }, 120_000);

  async function attack(userId: string | null, sql: string): Promise<string> {
    await db.exec("begin");
    try {
      await db.exec("set local role rout_app");
      for (const st of contextStatements({ userId, workspaceId: null })) {
        await db.query(st.query, st.params as unknown[]);
      }
      const r = await db.query<{ n?: number }>(sql);
      await db.exec("commit");
      const n = r.rows[0]?.n ?? r.affectedRows ?? 0;
      return `rows:${n}`;
    } catch (error) {
      await db.exec("rollback");
      return sqlstate(error) ?? "unknown-error";
    }
  }

  for (const c of CROSS_TENANT_CASES) {
    it(`xtenant ${c.name}: ${c.note}`, async () => {
      expect(await attack(c.as, c.sql)).toBe(c.expect);
    });
  }
});
