-- 0311 — S1 vervolg, klasse A: systeem-only SECURITY DEFINER-functies zonder
-- aanroeper in app-code (expand/contract in één, forward-only).
--
-- Achtergrond: security-audit S1 (2026-12-12), vervolg op 0309. Van de 560
-- definers in db/schema.snapshot.json op main 44c2a906 hebben er 117 geen
-- verwijzing in src/ of worker/ (tests uitgezonderd). Daarvan zijn er 7 al
-- in 0309 naar rout_system verhuisd, 19 bewust rout_app-entry gebleven
-- (rout_public_*, rout_admin_trust_*, anon_*; zie 0309 sectie 5,
-- plus rout_handle_available, het 0298-entry-point) en 20
-- policy/trigger/constraint-helpers die rout_app nodig heeft om policies
-- en constraints te evalueren. De resterende 71 staan hieronder:
--
--   * 57 interne helpers die alleen andere definers aanroepen. Die draaien
--     als owner, dus rout_app/PUBLIC-EXECUTE is pure blootstelling: een
--     app-context (of SQL-injectie als rout_app) kon ze direct aanroepen,
--     inclusief rout_trust_log, rout_audit_insert en de recovery_v4-helpers.
--     EXECUTE gaat naar alleen de owner.
--   * 14 verweesde entry-points zonder aanroeper in app-code of andere
--     definers (o.a. de vervangen rout_recovery_ceremony_put/get/status,
--     rout_pairwise_register, rout_shadow_mute_trust). EXECUTE gaat van
--     rout_app/PUBLIC af; 10 daarvan krijgen rout_system zodat een
--     systeem-aanroeper ze nog kan draaien zoals de 0309-ledger-jobs.
--     seed_demo_content, grant_signup_badges en generate_unique_handle
--     waren al owner-only (0261) en blijven dat; vault_enclave.pake_setup_get
--     krijgt bewust geen rout_system-grant (vault blijft owner-only).
--
-- Volledige classificatie van alle 560 definers:
-- docs/security/definer-inventory.md. Rollback: grant execute ... to
-- rout_app per functie; er verandert geen data en geen body.
-- Overloads tellen apart (vandaar de twee rout_recovery_ceremony_put);
-- de volledige replay moet exact 71 raken, zie de bijbehorende test.

do $$
declare
  r record;
  n integer := 0;
begin
  for r in
    select p.oid::regprocedure as fn
      from pg_catalog.pg_proc p
      join pg_catalog.pg_namespace ns on ns.oid = p.pronamespace
     where p.prosecdef
       and (ns.nspname, p.proname) in (values
      ('public','feedback_form_is_public'),
      ('public','generate_unique_handle'),
      ('public','grant_signup_badges'),
      ('public','profile_event_is_public'),
      ('public','rout_audit_insert'),
      ('public','rout_booking_adjacent_ok'),
      ('public','rout_booking_cache_free'),
      ('public','rout_booking_edge_busy'),
      ('public','rout_booking_group_ids'),
      ('public','rout_booking_horizon_end'),
      ('public','rout_booking_host_free'),
      ('public','rout_booking_ledger_append'),
      ('public','rout_booking_ledger_caller'),
      ('public','rout_booking_ledger_salt'),
      ('public','rout_booking_lock_hosts'),
      ('public','rout_booking_lock_type'),
      ('public','rout_booking_pick_hosts'),
      ('public','rout_booking_start_problem'),
      ('public','rout_booking_type_public'),
      ('public','rout_booking_type_zone'),
      ('public','rout_booking_within_limits'),
      ('public','rout_booking_zone'),
      ('public','rout_caller_has_admin_permission'),
      ('public','rout_didit_attested'),
      ('public','rout_handle_registry_move'),
      ('public','rout_handle_shape_ok'),
      ('public','rout_identity_account_visible'),
      ('public','rout_oauth_can_manage'),
      ('public','rout_pairwise_register'),
      ('public','rout_phone_mark_verified'),
      ('public','rout_psp_public_owner'),
      ('public','rout_purge_expired_agent_sandboxes'),
      ('public','rout_qa_charge'),
      ('public','rout_qa_owner'),
      ('public','rout_recovery_caller_admin'),
      ('public','rout_recovery_ceremony_get'),
      ('public','rout_recovery_ceremony_put'),
      ('public','rout_recovery_ceremony_put'),
      ('public','rout_recovery_ceremony_status'),
      ('public','rout_require_admin'),
      ('public','rout_require_member'),
      ('public','rout_root_handle_eligible'),
      ('public','rout_sealed_envelope_ok'),
      ('public','rout_sealed_epoch_ok'),
      ('public','rout_shadow_mute_trust'),
      ('public','rout_trust_end_mandates'),
      ('public','rout_trust_entity_insert'),
      ('public','rout_trust_entity_recompute'),
      ('public','rout_trust_event_hash'),
      ('public','rout_trust_evidence_close'),
      ('public','rout_trust_log'),
      ('public','rout_trust_mandate_end'),
      ('public','rout_trust_objection_file'),
      ('public','rout_user_has_legal_identity'),
      ('public','rout_user_identity_attested_at'),
      ('public','rout_ws_group_active'),
      ('public','rout_ws_group_envelope_ok'),
      ('public','rout_ws_group_epoch_ok'),
      ('public','rout_ws_group_manager'),
      ('public','rout_ws_support_manager'),
      ('public','rout_ws_support_names'),
      ('public','rout_ws_support_owner_kyc'),
      ('public','seed_demo_content'),
      ('vault_enclave','pake_setup_get'),
      ('vault_enclave','passkey_attestation_identity'),
      ('vault_enclave','recovery_v4_consume'),
      ('vault_enclave','recovery_v4_end'),
      ('vault_enclave','recovery_v4_fresh'),
      ('vault_enclave','recovery_v4_ids'),
      ('vault_enclave','recovery_v4_lock'),
      ('vault_enclave','recovery_v4_store'))
  loop
    execute format('revoke execute on function %s from rout_app, public', r.fn);
    n := n + 1;
  end loop;
  -- Geen harde telling: deel-replays in tests (db/ tot een ouder nummer plus
  -- deze migratie) missen legitiem een deel van de lijst. De volledige
  -- replay-telling (71) staat in definer-system-only-0311.test.ts.
  raise notice '0311: EXECUTE revoked on % system-only definers', n;
end $$;

-- Systeem-pad voor de 10 verweesde public entry-points (0309-patroon).
do $$
declare
  r record;
  n integer := 0;
begin
  for r in
    select p.oid::regprocedure as fn
      from pg_catalog.pg_proc p
      join pg_catalog.pg_namespace ns on ns.oid = p.pronamespace
     where p.prosecdef
       and (ns.nspname, p.proname) in (values
      ('public','rout_pairwise_register'),
      ('public','rout_purge_expired_agent_sandboxes'),
      ('public','rout_recovery_ceremony_get'),
      ('public','rout_recovery_ceremony_put'),
      ('public','rout_recovery_ceremony_put'),
      ('public','rout_recovery_ceremony_status'),
      ('public','rout_shadow_mute_trust'),
      ('public','rout_trust_mandate_end'),
      ('public','rout_trust_objection_file'),
      ('public','rout_ws_group_active'))
  loop
    execute format('grant execute on function %s to rout_system', r.fn);
    n := n + 1;
  end loop;
  raise notice '0311: rout_system granted on % orphaned definers', n;
end $$;
