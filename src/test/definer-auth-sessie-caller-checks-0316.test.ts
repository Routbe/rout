// @vitest-environment node
/**
 * db/0316 on an offline replay of db/: auth/sessie (klasse I).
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
  ["rout_hw_record_scan", "select public.rout_hw_record_scan('00000000-0000-4000-8000-0000000000ff'::uuid, false)"],
  ["rout_oauth_debug_log", "select public.rout_oauth_debug_log('x@example.test', 'x@example.test', 'x@example.test', 'x@example.test', '{}'::jsonb)"],
  ["rout_oauth_signing_key_retire_legacy", "select public.rout_oauth_signing_key_retire_legacy('x@example.test')"],
  ["rout_oauth_signing_key_rotate", "select public.rout_oauth_signing_key_rotate('x@example.test', '{}'::jsonb, 'x@example.test', 'x@example.test', 'x@example.test', 'x@example.test')"],
  ["rout_oauth_signing_keys_wipe", "select public.rout_oauth_signing_keys_wipe(array['x']::text[])"],
];
const ALREADY_BOUND: Array<[string, string]> = [
  ["public.rout_card_token_use", "used_nonces"],
  ["public.rout_hw_consume_challenge", "nonce_hash"],
  ["public.rout_hw_issue_challenge", "hardware_challenges"],
  ["public.rout_recovery_request_file", "auth_recovery_requests"],
  ["public.signin_guard_record", "signin_throttle"],
  ["vault_enclave.auth_pow_issue", "auth_pow_challenges"],
  ["vault_enclave.begin_card_step_up", "caller_user_id()"],
  ["vault_enclave.claim_card_step_up", "caller_user_id()"],
  ["vault_enclave.complete_card_step_up", "caller_user_id()"],
  ["vault_enclave.confirm_sdm_recovery", "tap_digest"],
  ["vault_enclave.confirm_sdm_tap", "tap_digest"],
  ["vault_enclave.consume_sdm_tap", "caller_user_id()"],
  ["vault_enclave.mark_sdm_batch_exported", "rout_is_admin_member"],
  ["vault_enclave.pake_login_begin", "pake_handshakes"],
  ["vault_enclave.pake_login_claim", "claimed_at"],
  ["vault_enclave.pake_login_granted", "claimed_at"],
  ["vault_enclave.record_passkey_attestation", "caller_user_id()"],
  ["vault_enclave.recovery_v4_abort", "caller_user_id()"],
  ["vault_enclave.recovery_v4_confirm_card", "caller_user_id()"],
  ["vault_enclave.recovery_v4_report_compromise", "caller_user_id()"],
  ["vault_enclave.register_pake_setup", "caller_user_id()"],
  ["vault_enclave.register_sdm_batch", "rout_is_admin_member"],
  ["vault_enclave.register_sdm_card", "caller_user_id()"],
  ["vault_enclave.register_sdm_fleet_key", "rout_is_admin_member"],
  ["vault_enclave.register_sdm_station", "rout_is_admin_member"],
  ["vault_enclave.retire_sdm_station", "rout_is_admin_member"],
  ["vault_enclave.retrieve_sdm_for_recovery", "sdm_failures"],
  ["vault_enclave.revoke_member_cards", "caller_user_id()"],
  ["vault_enclave.store_pake_signup_registration", "caller_user_id()"],
];

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0316@example.test'), ('${ADMIN}', 'admin-0316@example.test')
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

describe("db/0316 auth/sessie (klasse I) caller-checks", () => {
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
