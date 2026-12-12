// @vitest-environment node
/**
 * db/0323 S1 read-only, domein systeem/geheim/ops: geheim/systeem-reads
 * weigeren een gewone sessie-context (42501), blijven context-loos
 * (systeem) en voor admin werken, guard-self weigert andermans data, en
 * de al-gebonden admin-trust functies houden hun binding in de body.
 * Neon wordt niet geraakt.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000c1";
const ADMIN = "00000000-0000-4000-8000-0000000000c2";
const OTHER = "00000000-0000-4000-8000-0000000000c3";
const GUARD = /system or admin only|caller mismatch/;

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0323@example.test'), ('${ADMIN}', 'admin-0323@example.test'),
      ('${OTHER}', 'other-0323@example.test')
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

const SYS_CALLS = [
  "select public.contact_submissions_recent_count('x', 10)",
  "select public.email_freeze_owner('x')",
  "select public.rout_admin_email_eligible('a@example.test')",
  "select * from public.rout_alias_jobs_pending(1)",
  "select * from public.rout_alias_queue_summary()",
  "select public.rout_altcha_store_ready()",
  "select public.rout_any_admin()",
  "select * from public.rout_audit_head(current_date)",
  "select public.rout_didit_usage_count()",
  "select * from public.rout_due_sunset_accounts()",
  `select * from public.rout_entitlement_overrides('user', '${OTHER}'::uuid)`,
  "select * from public.rout_mastodon_app_get('https://example.test', 'https://rout.be/cb')",
  "select public.rout_oauth_client_get('nope')",
  "select public.rout_oauth_client_secret_hash('nope')",
  "select * from public.rout_oauth_signing_keys_list()",
  "select * from public.rout_profile_field_keys()",
  `select public.rout_profile_notify_address('${OTHER}'::uuid, 'booking_request')`,
  "select public.rout_reviewer_admin_id()",
  "select * from public.rout_subscriber_platform_counts()",
  "select public.rout_telegram_contact_get(1)",
  "select public.rout_trust_domain_sweep(1)",
  `select * from public.rout_weather_cache_read('${"a".repeat(64)}')`,
  "select * from public.rout_webhook_delivery_due(1)",
];

describe("db/0323 S1 systeem/geheim/ops", () => {
  it("a signed-in non-admin cannot read secrets/system queues", async () => {
    for (const sql of SYS_CALLS) {
      await asApp(MEMBER, async () => {
        await expect(db.query(sql), sql).rejects.toThrow(GUARD);
      });
    }
    await asApp(MEMBER, async () => {
      await expect(db.query(
        "select public.rout_audit_write_system('AUTO_PAYMENT_VERIFIED', null, 'x', 'y')",
      )).rejects.toThrow(GUARD);
    });
  });

  it("system and admin keep working", async () => {
    for (const caller of [null, ADMIN]) {
      for (const sql of SYS_CALLS) {
        await asApp(caller, async () => { await q(sql); });
      }
    }
  });

  it("guard-self: own permissions/consent yes, another member's no", async () => {
    await asApp(MEMBER, async () => {
      await q(`select public.rout_admin_permissions_of('${MEMBER}'::uuid)`);
      await q(`select public.rout_oauth_consent_active('${MEMBER}'::uuid, 'client', null)`);
    });
    await asApp(MEMBER, async () => {
      await expect(db.query(`select public.rout_admin_permissions_of('${OTHER}'::uuid)`))
        .rejects.toThrow(GUARD);
    });
    await asApp(MEMBER, async () => {
      await expect(db.query(`select public.rout_oauth_consent_active('${OTHER}'::uuid, 'client', null)`))
        .rejects.toThrow(GUARD);
    });
  });

  it("already-bound/public classification stays pinned", async () => {
    const rows = await q(`
      select p.proname as n, pg_get_functiondef(p.oid) as def
        from pg_proc p join pg_namespace s on s.oid = p.pronamespace
       where s.nspname = 'public' and p.proname in
         ('rout_admin_trust_mandate_set','rout_admin_trust_objection_decide','rout_admin_trust_objections')`);
    expect(rows).toHaveLength(3);
    for (const r of rows) expect(String(r["def"])).toContain("rout_recovery_caller_admin");
    await asApp(MEMBER, async () => {
      expect((await q("select public.rout_oauth_client_verified('nope') as v"))[0]!["v"]).toBe(false);
    });
  });

  it("rout_system holds EXECUTE and PUBLIC does not on guarded functions", async () => {
    for (const f of [
      "public.rout_oauth_signing_keys_list()",
      "public.rout_oauth_client_secret_hash(text)",
      "public.rout_webhook_delivery_due(integer)",
      "public.rout_profile_field_keys()",
    ]) {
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
