// @vitest-environment node
/**
 * db/0311 on an offline replay of db/: the 71 system-only definers without an
 * app-code caller lose rout_app/PUBLIC EXECUTE, 10 orphaned entry points move
 * to rout_system, and definer-to-definer calls keep working as the owner.
 * Neon is not touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const REVOKED: Array<[string, string]> = [["public", "feedback_form_is_public"], ["public", "generate_unique_handle"], ["public", "grant_signup_badges"], ["public", "profile_event_is_public"], ["public", "rout_audit_insert"], ["public", "rout_booking_adjacent_ok"], ["public", "rout_booking_cache_free"], ["public", "rout_booking_edge_busy"], ["public", "rout_booking_group_ids"], ["public", "rout_booking_horizon_end"], ["public", "rout_booking_host_free"], ["public", "rout_booking_ledger_append"], ["public", "rout_booking_ledger_caller"], ["public", "rout_booking_ledger_salt"], ["public", "rout_booking_lock_hosts"], ["public", "rout_booking_lock_type"], ["public", "rout_booking_pick_hosts"], ["public", "rout_booking_start_problem"], ["public", "rout_booking_type_public"], ["public", "rout_booking_type_zone"], ["public", "rout_booking_within_limits"], ["public", "rout_booking_zone"], ["public", "rout_caller_has_admin_permission"], ["public", "rout_didit_attested"], ["public", "rout_handle_registry_move"], ["public", "rout_handle_shape_ok"], ["public", "rout_identity_account_visible"], ["public", "rout_oauth_can_manage"], ["public", "rout_pairwise_register"], ["public", "rout_phone_mark_verified"], ["public", "rout_psp_public_owner"], ["public", "rout_purge_expired_agent_sandboxes"], ["public", "rout_qa_charge"], ["public", "rout_qa_owner"], ["public", "rout_recovery_caller_admin"], ["public", "rout_recovery_ceremony_get"], ["public", "rout_recovery_ceremony_put"], ["public", "rout_recovery_ceremony_put"], ["public", "rout_recovery_ceremony_status"], ["public", "rout_require_admin"], ["public", "rout_require_member"], ["public", "rout_root_handle_eligible"], ["public", "rout_sealed_envelope_ok"], ["public", "rout_sealed_epoch_ok"], ["public", "rout_shadow_mute_trust"], ["public", "rout_trust_end_mandates"], ["public", "rout_trust_entity_insert"], ["public", "rout_trust_entity_recompute"], ["public", "rout_trust_event_hash"], ["public", "rout_trust_evidence_close"], ["public", "rout_trust_log"], ["public", "rout_trust_mandate_end"], ["public", "rout_trust_objection_file"], ["public", "rout_user_has_legal_identity"], ["public", "rout_user_identity_attested_at"], ["public", "rout_ws_group_active"], ["public", "rout_ws_group_envelope_ok"], ["public", "rout_ws_group_epoch_ok"], ["public", "rout_ws_group_manager"], ["public", "rout_ws_support_manager"], ["public", "rout_ws_support_names"], ["public", "rout_ws_support_owner_kyc"], ["public", "seed_demo_content"], ["vault_enclave", "pake_setup_get"], ["vault_enclave", "passkey_attestation_identity"], ["vault_enclave", "recovery_v4_consume"], ["vault_enclave", "recovery_v4_end"], ["vault_enclave", "recovery_v4_fresh"], ["vault_enclave", "recovery_v4_ids"], ["vault_enclave", "recovery_v4_lock"], ["vault_enclave", "recovery_v4_store"]];
const SYSTEM: Array<[string, string]> = [["public", "rout_pairwise_register"], ["public", "rout_purge_expired_agent_sandboxes"], ["public", "rout_recovery_ceremony_get"], ["public", "rout_recovery_ceremony_put"], ["public", "rout_recovery_ceremony_put"], ["public", "rout_recovery_ceremony_status"], ["public", "rout_shadow_mute_trust"], ["public", "rout_trust_mandate_end"], ["public", "rout_trust_objection_file"], ["public", "rout_ws_group_active"]];

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec("create role rout_check_other_0311 nologin");
}, 300_000);
afterAll(async () => { await db?.close(); });

async function privileges(pairs: Array<[string, string]>) {
  const values = pairs.map(([s, n]) => `('${s}','${n}')`).join(",");
  return (await db.query<{ n: number; app: boolean; other: boolean; sys: boolean; sys_any: boolean }>(`
    select count(*)::int as n,
           bool_or(has_function_privilege('rout_app', p.oid, 'execute')) as app,
           bool_or(has_function_privilege('rout_check_other_0311', p.oid, 'execute')) as other,
           bool_and(has_function_privilege('rout_system', p.oid, 'execute')) as sys,
           bool_or(has_function_privilege('rout_system', p.oid, 'execute')) as sys_any
      from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
     where p.prosecdef and (ns.nspname, p.proname) in (values ${values})`)).rows[0]!;
}

describe("db/0311 system-only definers", () => {
  it("all 71 lose rout_app and arbitrary-role EXECUTE", async () => {
    const r = await privileges(REVOKED);
    expect(r.n).toBe(71);
    expect(r.app).toBe(false);
    expect(r.other).toBe(false);
  });

  it("exactly the 10 orphaned public entry points keep a rout_system path", async () => {
    const sys = await privileges(SYSTEM);
    expect(sys).toMatchObject({ n: 10, app: false, sys: true });
    const rest = REVOKED.filter(([s, n]) => !SYSTEM.some(([ss, nn]) => ss === s && nn === n));
    const r = await privileges(rest);
    expect(r.n).toBe(61);
    expect(r.sys_any).toBe(false);
  });

  it("rout_app can no longer call an orphan directly; rout_system still can", async () => {
    await db.exec("begin; set local role rout_app;");
    await expect(db.query("select public.generate_unique_handle('probe')"))
      .rejects.toThrow(/permission denied/);
    await db.exec("rollback;");
    await db.exec("begin; set local role rout_system;");
    try {
      const rows = (await db.query<{ h: string }>(
        "select public.rout_purge_expired_agent_sandboxes() as h")).rows;
      expect(rows).toHaveLength(1);
    } finally {
      await db.exec("rollback;");
    }
  });

  it("an entry definer still runs its revoked internal helpers as owner", async () => {
    // rout_booking_create_sealed validates via rout_sealed_envelope_ok, one of
    // the 57 internal helpers revoked above; the bogus envelope must still be
    // answered with invalid_intake instead of a permission error.
    await db.exec("begin; set local role rout_app;");
    try {
      const r = (await db.query<{ r: { reason: string } }>(`
        select public.rout_booking_create_sealed(
          '00000000-0000-4000-8000-0000000000aa'::uuid, now(), 'Europe/Brussels',
          '00000000-0000-4000-8000-0000000000ab'::uuid,
          '[{"ref":"00000000-0000-4000-8000-0000000000ac","envelope":"x","hash":"${"0".repeat(64)}" }]'::jsonb,
          '0123456789abcdef', 1, null, null) as r`)).rows[0]!.r;
      expect(r.reason).toBe("invalid_intake");
    } finally {
      await db.exec("rollback;");
    }
  });
});
