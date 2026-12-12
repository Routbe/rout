// @vitest-environment node
/**
 * db/0321 on an offline replay of db/: the three public writing definers
 * (signin_guard_record, rout_contact_submission_finish,
 * rout_rate_limit_check_and_increment) plus their neighbours refuse a
 * signed-in non-admin context, keep working context-less (system) and for
 * an admin, and contact-finish additionally needs the one-time token only
 * the create caller received. Neon is not touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000f1";
const ADMIN = "00000000-0000-4000-8000-0000000000f2";
const HASH = "b".repeat(64);
const BUCKET = `login:${"a".repeat(64)}`;
const GUARD = /system or admin only/;

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0321@example.test'), ('${ADMIN}', 'admin-0321@example.test')
    on conflict (id) do nothing;
    insert into public.user_roles (user_id, role) values ('${ADMIN}', 'admin')
    on conflict do nothing;`);
}, 300_000);
afterAll(async () => { await db?.close(); });

async function asApp<T>(caller: string | null, fn: () => Promise<T>): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    return await fn();
  } finally {
    await db.exec("rollback;");
  }
}
const q = async (sql: string, params: unknown[] = []) =>
  (await db.query(sql, params)).rows as Array<Record<string, unknown>>;

describe("db/0321 public writing definers hardening", () => {
  it("a signed-in non-admin cannot lock/clear a victim, spend their bucket, or finish their submission", async () => {
    const attacks: Array<[string, unknown[]]> = [
      [`select public.signin_guard_record('${HASH}', false)`, []],
      [`select public.signin_guard_record('${HASH}', true)`, []],
      [`select public.signin_guard_status('${HASH}')`, []],
      [`select * from public.rout_rate_limit_check_and_increment('${BUCKET}', 60)`, []],
      [`select public.rout_rate_limit_peek('${BUCKET}', 60)`, []],
      ["select public.rout_contact_submission_finish($1::uuid, $2, 'failed', 'x')",
        ["00000000-0000-4000-8000-0000000000ff", HASH]],
      [`select * from public.rout_contact_submission_create('N','n@example.test','S','M','nl',null,'general','Algemeen','Normaal','{}'::jsonb,null,null,null,null)`, []],
    ];
    for (const [sql, params] of attacks) {
      await asApp(MEMBER, async () => {
        await expect(db.query(sql, params), sql).rejects.toThrow(GUARD);
      });
    }
  });

  it("system and admin keep working; malformed hash/bucket/window are refused", async () => {
    for (const caller of [null, ADMIN]) {
      await asApp(caller, async () => {
        expect((await q(`select public.signin_guard_record('${HASH}', false) as r`))[0]!["r"])
          .toMatchObject({ locked: false });
        expect((await q(`select * from public.rout_rate_limit_check_and_increment('${BUCKET}', 60)`))[0])
          .toMatchObject({ hits: 1, prev: 0 });
      });
    }
    const malformed: Array<[string, RegExp]> = [
      ["select public.signin_guard_record('not-a-hash', true)", /invalid identity hash/],
      ["select * from public.rout_rate_limit_check_and_increment('login:abc', 60)", /invalid rate limit/],
      [`select * from public.rout_rate_limit_check_and_increment('${BUCKET}', 604800)`, /invalid rate limit/],
    ];
    for (const [sql, pattern] of malformed) {
      await asApp(null, async () => {
        await expect(db.query(sql), sql).rejects.toThrow(pattern);
      });
    }
  });

  it("contact finish needs the one-time token, not just the submission id", async () => {
    await asApp(null, async () => {
      const created = (await q(
        `select * from public.rout_contact_submission_create('N','n@example.test','S','M','nl',null,'general','Algemeen','Normaal','{}'::jsonb,null,null,null,null)`,
      ))[0]!;
      const id = String(created["id"]);
      const token = String(created["finish_token"]);
      expect(token).toMatch(/^[0-9a-f]{64}$/);
      // Knowing the id (and guessing a token) is not enough.
      expect((await q("select public.rout_contact_submission_finish($1::uuid, $2, 'failed', 'x') as ok",
        [id, "c".repeat(64)]))[0]!["ok"]).toBe(false);
      // The real token finishes exactly once; reuse is a no-op.
      expect((await q("select public.rout_contact_submission_finish($1::uuid, $2, 'sent', null) as ok",
        [id, token]))[0]!["ok"]).toBe(true);
      expect((await q("select public.rout_contact_submission_finish($1::uuid, $2, 'failed', 'later') as ok",
        [id, token]))[0]!["ok"]).toBe(false);
    });
  });

  it("rout_system holds EXECUTE and PUBLIC does not (role-split ready)", async () => {
    const fns = [
      "public.signin_guard_record(text, boolean)",
      "public.signin_guard_status(text)",
      "public.rout_rate_limit_check_and_increment(text, integer)",
      "public.rout_rate_limit_peek(text, integer)",
      "public.rout_contact_submission_finish(uuid, text, text, text)",
    ];
    for (const f of fns) {
      const rows = await q(
        `select has_function_privilege('rout_system', $1, 'execute') as sys,
                has_function_privilege('rout_app', $1, 'execute') as app`, [f]);
      expect(rows[0], f).toMatchObject({ sys: true, app: true });
      const pub = await q(
        `select count(*)::int as n from aclexplode((select proacl from pg_proc where oid = $1::regprocedure)) a where a.grantee = 0`, [f]);
      expect(pub[0]!["n"], f).toBe(0);
    }
  });
});
