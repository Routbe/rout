// @vitest-environment node
/**
 * db/0317 on an offline replay of db/: workspace/admin + booking/agent/jobs (klasse J/K).
 * Guarded definers refuse a signed-in non-admin/non-owner context and keep
 * working without context (system) and for an admin. Functions that were
 * already caller/token/public bound keep their binding marker in the body.
 * Neon is not touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000e1";
const ADMIN = "00000000-0000-4000-8000-0000000000e2";
const GUARDED: Array<[string, string]> = [
  ["rout_telegram_contact_forget", "select public.rout_telegram_contact_forget(1)"],
  ["rout_telegram_contact_remember", "select public.rout_telegram_contact_remember(1, 'x@example.test')"],
  ["rout_trust_domain_report", "select public.rout_trust_domain_report('00000000-0000-4000-8000-0000000000ff'::uuid, false)"],
  ["rout_alias_job_enqueue", "select public.rout_alias_job_enqueue('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', '{}'::jsonb, 1)"],
  ["rout_alias_job_finish", "select public.rout_alias_job_finish('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', 1, 'x@example.test')"],
  ["rout_alias_job_requeue_user", "select public.rout_alias_job_requeue_user('00000000-0000-4000-8000-0000000000ff'::uuid)"],
  ["rout_availability_enqueue", "select public.rout_availability_enqueue('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', 1, false)"],
  ["rout_availability_retry", "select public.rout_availability_retry('00000000-0000-4000-8000-0000000000ff'::uuid, 1)"],
  ["rout_booking_release_hold", "select public.rout_booking_release_hold('00000000-0000-4000-8000-0000000000ff'::uuid)"],
  ["rout_booking_request_resolve", "select public.rout_booking_request_resolve('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test')"],
  ["rout_booking_set_checkout", "select public.rout_booking_set_checkout('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test')"],
  ["rout_forwarding_send_check", "select public.rout_forwarding_send_check('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', 1, 1, 1)"],
  ["rout_merge_ticket_bind", "select public.rout_merge_ticket_bind('00000000-0000-4000-8000-0000000000ff'::uuid, '00000000-0000-4000-8000-0000000000ff'::uuid)"],
  ["rout_webhook_delivery_enqueue", "select public.rout_webhook_delivery_enqueue('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', '{}'::jsonb)"],
  ["rout_webhook_delivery_result", "select public.rout_webhook_delivery_result('00000000-0000-4000-8000-0000000000ff'::uuid, 1, 'x@example.test', 1)"],
];
const ALREADY_BOUND: Array<[string, string]> = [
  ["public.delete_account", "auth.uid()"],
  ["public.rout_agent_audit_mark_reverted", "rout_workspace_role"],
  ["public.rout_identity_label_put", "rout_identity_account_visible"],
  ["public.rout_identity_records_purge", "rout_purge_due"],
  ["public.rout_onboarding_drafts_purge", "rout_purge_due"],
  ["public.rout_profile_field_key_register", "ring_exists"],
];

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0317@example.test'), ('${ADMIN}', 'admin-0317@example.test')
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

const GUARD = /system or admin only|caller mismatch/;

describe("db/0317 workspace/admin + booking/agent/jobs (klasse J/K) caller-checks", () => {
  it("a signed-in non-admin/non-owner is refused by every guarded definer", async () => {
    for (const [name, sql] of GUARDED) {
      await asApp(MEMBER, async () => {
        await expect(db.query(sql), name).rejects.toThrow(GUARD);
      });
    }
  });

  it("system (no context) and admin are not refused by the guard", async () => {
    for (const caller of [null, ADMIN]) {
      for (const [name, sql] of GUARDED) {
        await asApp(caller, async () => {
          const err = await db.query(sql).then(() => null, (e: Error) => e);
          expect(err?.message ?? "", `${name} as ${caller ?? "system"}`).not.toMatch(GUARD);
        });
      }
    }
  });

  it("already-bound definers keep their binding marker and stay SECURITY DEFINER", async () => {
    for (const [sig, marker] of ALREADY_BOUND) {
      const rows = (await db.query(
        `select p.prosecdef as definer, pg_get_functiondef(p.oid) as def
           from pg_proc p join pg_namespace n on n.oid = p.pronamespace
          where n.nspname || '.' || p.proname = $1`, [sig],
      )).rows as Array<{ definer: boolean; def: string }>;
      expect(rows.length, sig).toBeGreaterThan(0);
      expect(rows[0]!.definer, sig).toBe(true);
      expect(rows[0]!.def, sig).toContain(marker);
    }
  });
});
