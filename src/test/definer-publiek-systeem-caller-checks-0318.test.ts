// @vitest-environment node
/**
 * db/0318 on an offline replay of db/: publiek/systeem overig (klasse K).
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
  ["rout_didit_usage_bump", "select public.rout_didit_usage_bump(1)"],
  ["rout_didit_usage_release", "select public.rout_didit_usage_release()"],
  ["rout_onboarding_draft_drop", "select public.rout_onboarding_draft_drop('x@example.test')"],
  ["rout_onboarding_draft_put", "select public.rout_onboarding_draft_put('x@example.test', '{}'::jsonb)"],
  ["rout_purge_expired_ephemeral_vaults", "select public.rout_purge_expired_ephemeral_vaults()"],
  ["rout_security_event_write", "select public.rout_security_event_write('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', 'x@example.test', 'x@example.test', '{}'::jsonb)"],
  ["rout_subscriber_sync_result", "select public.rout_subscriber_sync_result('00000000-0000-4000-8000-0000000000ff'::uuid, false, 'x@example.test')"],
  ["rout_weather_cache_lease", "select public.rout_weather_cache_lease('x@example.test')"],
  ["rout_weather_cache_store", "select public.rout_weather_cache_store('x@example.test', 'x@example.test')"],
  ["rout_webhook_event_claim", "select public.rout_webhook_event_claim('x@example.test', 'x@example.test', 'x@example.test')"],
  ["rout_webhook_event_finish", "select public.rout_webhook_event_finish('x@example.test', 'x@example.test', 'x@example.test', 'x@example.test', 1)"],
  ["rout_webhook_event_record", "select public.rout_webhook_event_record('x@example.test', 'x@example.test', 'x@example.test', 'x@example.test', 1, 'x@example.test')"],
];
const ALREADY_BOUND: Array<[string, string]> = [
  ["public.log_qr_scan", "qr_scans"],
  ["public.rout_contact_submission_finish", "contact_submissions"],
  ["public.rout_lead_capture_insert", "contact_form"],
  ["public.rout_poll_vote", "poll_votes"],
  ["public.rout_protocol_dpop_spend", "protocol_dpop_jti"],
  // rout_rate_limit_check_and_increment was removed by db/0334 (zero-IP).
  ["public.submit_public_feedback", "feedback_form_is_public"],
  ["vault_enclave.register_server_key", "caller_user_id()"],
];

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0318@example.test'), ('${ADMIN}', 'admin-0318@example.test')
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

describe("db/0318 publiek/systeem overig (klasse K) caller-checks", () => {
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
