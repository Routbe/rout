# SECURITY DEFINER-inventaris (S1, 2026-12-12; geregenereerd 2026-12-13)

Basis: main `894e52ba`, `db/schema.snapshot.json` (598 definers: 515 public, 83 vault_enclave; +1 in 0327, JAR jti-claim; +2 in 0331, sessie-binding read/write in klasse M; +3 in 0332, FAPI code-binding/refresh-grace in M/N; +11 in 0333, ZK-database in L/M; -2 in 0334, rate-limit-definers verwijderd in G/K).
De oorspronkelijke inventaris op main `44c2a906` telde 560 definers (477 public, 83 vault_enclave);
app-verwijzingen gezocht in `src/` en `worker/` (tests uitgezonderd), interne aanroepers uit andere
functiebodies, policy/trigger/constraint-verwijzingen uit de snapshot. Vervolg op 0309 (PR #29).
Caller-check betekent: de body verwijst naar `rout_current_user_id`, een admin/member-helper of
`anon_caller`. Token-gebonden betekent: een token/hash/secret/code/proof-argument dat de body verifieert.

| Klasse | Aantal | Aanpak |
|---|---:|---|
| A systeem-only, geen app-aanroeper (0311: EXECUTE-revoke) | 71 | 0311: EXECUTE-revoke rout_app/PUBLIC (deze PR) |
| B systeem-only, al gerevoket in 0309 | 7 | klaar (0309) |
| C bewust rout_app-entry, niet bedraad / eigen caller-check (0309-besluit) | 19 | bewust laten; eerst bedraden of eigen check verifiëren |
| D policy/trigger/constraint-helper zonder app-aanroeper (rout_app-EXECUTE nodig) | 20 | laten; rout_app nodig voor policy/constraint-evaluatie |
| E app-entry met caller-check in de body | 148 | klaar; alleen PUBLIC-revoke (0312) |
| F token-gebonden app-entry (token/hash in argumenten) | 76 | token verifieert de aanroeper; alleen PUBLIC-revoke (0312) |
| G read-only app-entry zonder caller-check | 121 | PUBLIC-revoke (0312); caller-check alleen waar de read gevoelig is |
| H schrijvend, geld/ledger, zonder caller-check | 12 | caller-check per functie (zelf/systeem/admin), kleine PR |
| I schrijvend, auth/sessie, zonder caller-check | 36 | caller-check of token-binding per functie, kleine PR |
| J schrijvend, workspace/admin, zonder caller-check | 4 | caller-check (member/admin) per functie, kleine PR |
| K schrijvend, overig, zonder caller-check | 44 | caller-check per functie; cron/systeem-deel in 0313 |
| L nieuw sinds 44c2a906, systeem/admin-guard in de body (0319/0320/0327/0333/0336/0337) | 18 | klaar; guard + PUBLIC-revoke bij aanmaak |
| M nieuw sinds 44c2a906, caller-gebonden aan de sessie (0319/0320/0322/0331/0332/0333/0337) | 15 | klaar; caller uit `rout_current_user_id`, PUBLIC-revoke bij aanmaak |
| N nieuw sinds 44c2a906, token/hash-gebonden (0314/0319/0320/0322/0332/0335) | 12 | klaar; hash/token verifieert de aanroeper, PUBLIC-revoke bij aanmaak |

Totaal: 603 (560 oorspronkelijk + 45 nieuw in L/M/N, incl. 0327 JAR jti-claim in L, 0331 sessie-binding in M, 0332 FAPI in M/N en 0333 ZK-database in L/M; -2 rate-limit-definers verwijderd in 0334 zero-IP, klasse G/K; +1 auth-lockout in 0335, klasse N; +1 audit-checkpoint-store in 0336, klasse L; +3 audit-outbox in 0337, klasse L/M). Resterend zonder caller-check en zonder token-binding in de oorspronkelijke telling: 219 (G t/m K), waarvan schrijvend 97; die zijn in 0313/0315-0318 en 0321/0323-0326 afgehandeld (zie `definer-caller-checks.md`).

Geregenereerd 2026-12-13: de 23 definers die na `44c2a906` zijn toegevoegd (0314: 5, 0319/0320: 14, 0322: 4) staan nu in klasse L/M/N hieronder, en de in 0321 gewijzigde signatuur van `rout_contact_submission_finish` (extra eenmalig finish-token) is bijgewerkt. Alle 23 zijn bij aanmaak gebouwd met `SET search_path TO 'pg_catalog', 'pg_temp'`, `revoke ... from public` en `grant execute ... to rout_app` (0322 ook `rout_system` indien aanwezig) in hun eigen migratie; L/M dragen een guard op `rout_current_user_id` met errcode 42501, N verifieert een token/hash-argument in de body (refresh-token-hash + client, idempotency scope/key/request-hash, sandbox key/PoW-hash, code-hash + PKCE-verifier, PAT key-id + secret-hash met expiry/revoke/kill-switch). `src/test/definer-inventory.test.ts` faalt zodra snapshot en deze inventaris uiteenlopen: een nieuwe, verwijderde of hernoemde SECURITY DEFINER zonder classificatie hier kan niet meer ongemerkt mergen.

## Vervolg (gestapeld, elk apart te reviewen)

1. `0311` klasse A (71) — deze PR.
2. `0312` PUBLIC-EXECUTE weg op alle definers, rout_app behoudt exact zijn huidige effectieve toegang.
3. `0313` caller-check systeem-of-admin op 11 cron/maintenance-definers uit klasse K/H.
4. Daarna H/I/J/K per domein in kleine PR's; G alleen waar een read meer lekt dan publiek bedoeld is.

## Volledige lijst per klasse

### A systeem-only, geen app-aanroeper (0311: EXECUTE-revoke) (71)

- `public.feedback_form_is_public(f feedback_forms)`
- `public.generate_unique_handle(_seed text)`
- `public.grant_signup_badges(_user_id uuid)`
- `public.profile_event_is_public(e profile_events)`
- `public.rout_audit_insert(p_admin uuid, p_email text, p_action text, p_target uuid, p_label text, p_notes text)`
- `public.rout_booking_adjacent_ok(p_host uuid, p_block_start timestamp with time zone, p_block_end timestamp with time zone)`
- `public.rout_booking_cache_free(p_host uuid, p_from timestamp with time zone, p_to timestamp with time zone)`
- `public.rout_booking_edge_busy(p_host uuid, p_from timestamp with time zone, p_to timestamp with time zone)`
- `public.rout_booking_group_ids(p_booking uuid)`
- `public.rout_booking_horizon_end(p_business_days integer, p_max_days integer, p_zone text, p_now timestamp with time zone)`
- `public.rout_booking_host_free(p_host uuid, p_event_type uuid, p_start timestamp with time zone, p_block_start timestamp with time zone, p_block_end timestamp with time zone, p_capacity integer)`
- `public.rout_booking_ledger_append(b bookings, p_kind text, p_commit bytea)`
- `public.rout_booking_ledger_caller()`
- `public.rout_booking_ledger_salt(p_booking uuid)`
- `public.rout_booking_lock_hosts(p_hosts uuid[], p_from timestamp with time zone, p_to timestamp with time zone)`
- `public.rout_booking_lock_type(p_event_type uuid, p_start timestamp with time zone)`
- `public.rout_booking_pick_hosts(p_event_type uuid, p_start timestamp with time zone, p_hold uuid)`
- `public.rout_booking_start_problem(p_event_type uuid, p_start timestamp with time zone)`
- `public.rout_booking_type_public(p_id uuid)`
- `public.rout_booking_type_zone(p_event_type uuid)`
- `public.rout_booking_within_limits(p_event_type uuid, p_host uuid, p_start timestamp with time zone, p_hold uuid)`
- `public.rout_booking_zone(p_zone text, p_host uuid)`
- `public.rout_caller_has_admin_permission(p_permission text)`
- `public.rout_didit_attested(p_user uuid)`
- `public.rout_handle_registry_move(p_user uuid, p_namespace handle_namespace, p_profile uuid, p_new text, p_status handle_status)`
- `public.rout_handle_shape_ok(p_handle text)`
- `public.rout_identity_account_visible(p_account text)`
- `public.rout_oauth_can_manage(p_client text)`
- `public.rout_pairwise_register(p_sub text, p_sector_hash text, p_public_key text)`
- `public.rout_phone_mark_verified(p_row phone_otp_codes)`
- `public.rout_psp_public_owner(p_user uuid)`
- `public.rout_purge_expired_agent_sandboxes()`
- `public.rout_qa_charge(p_recipient uuid, p_abuse_key text, p_net text)`
- `public.rout_qa_owner(p_handle text, p_space text)`
- `public.rout_recovery_caller_admin()`
- `public.rout_recovery_ceremony_get()`
- `public.rout_recovery_ceremony_put(p_ceremony_id text, p_key_id text, p_sealed_master text, p_device_shard text, p_paper_shard text, p_server_shard text, p_card_shard text, p_device_credential text, p_login_key text)`
- `public.rout_recovery_ceremony_put(p_ceremony_id text, p_key_id text, p_sealed_master text, p_device_shard text, p_paper_shard text, p_server_shard text, p_device_credential text, p_login_key text)`
- `public.rout_recovery_ceremony_status()`
- `public.rout_require_admin()`
- `public.rout_require_member()`
- `public.rout_root_handle_eligible(p_user uuid)`
- `public.rout_sealed_envelope_ok(p text)`
- `public.rout_sealed_epoch_ok(p integer)`
- `public.rout_shadow_mute_trust()`
- `public.rout_trust_end_mandates(p_ws uuid, p_holder uuid, p_level text, p_status text, p_reason text, p_actor uuid)`
- `public.rout_trust_entity_insert(p_ws uuid, p_kind text, p_nullifier bytea, p_country text, p_evidence bytea, p_public_name text, p_actor uuid)`
- `public.rout_trust_entity_recompute(p_ws uuid)`
- `public.rout_trust_event_hash(p_prev bytea, p_ws uuid, p_subject uuid, p_event text, p_actor uuid, p_detail jsonb, p_at timestamp with time zone)`
- `public.rout_trust_evidence_close(p_id uuid, p_status text, p_code text, p_actor uuid, p_detail jsonb)`
- `public.rout_trust_log(p_ws uuid, p_subject uuid, p_event text, p_actor uuid, p_detail jsonb)`
- `public.rout_trust_mandate_end(p_id uuid)`
- `public.rout_trust_objection_file(p_slug text, p_reason text)`
- `public.rout_user_has_legal_identity(p_user uuid)`
- `public.rout_user_identity_attested_at(p_user uuid)`
- `public.rout_ws_group_active(p_ws uuid)`
- `public.rout_ws_group_envelope_ok(p_envelope text, p_kind text)`
- `public.rout_ws_group_epoch_ok(p_bucket integer)`
- `public.rout_ws_group_manager(p_ws uuid)`
- `public.rout_ws_support_manager(p_ws uuid)`
- `public.rout_ws_support_names(p_ws uuid)`
- `public.rout_ws_support_owner_kyc(p_ws uuid)`
- `public.seed_demo_content(_user_id uuid)`
- `vault_enclave.pake_setup_get(p_kid bytea)`
- `vault_enclave.passkey_attestation_identity(p_caller uuid)`
- `vault_enclave.recovery_v4_consume(p_caller uuid, p_proof uuid)`
- `vault_enclave.recovery_v4_end(p_ceremony uuid, p_status text)`
- `vault_enclave.recovery_v4_fresh(p_caller uuid, p_proof uuid)`
- `vault_enclave.recovery_v4_ids(p_caller uuid, OUT p_pend uuid, OUT p_act uuid)`
- `vault_enclave.recovery_v4_lock(p_caller uuid)`
- `vault_enclave.recovery_v4_store(p_caller uuid, p_key text, p_op text, p_digest bytea, p_answer jsonb)`

### B systeem-only, al gerevoket in 0309 (7)

- `public.rout_booking_ledger_attest(p_seq bigint, p_key_id text, p_signature text)`
- `public.rout_booking_ledger_attestations(p_after bigint, p_limit integer)`
- `public.rout_booking_ledger_drift()`
- `public.rout_booking_ledger_pending_hosts(p_key_id text, p_limit integer)`
- `public.rout_booking_ledger_unsigned(p_key_id text, p_limit integer)`
- `public.rout_booking_ledger_verify()`
- `public.rout_booking_request_create(p_profile uuid, p_guest_name text, p_guest_email text, p_date date, p_time text, p_message text, p_duration integer, p_title text)`

### C bewust rout_app-entry, niet bedraad / eigen caller-check (0309-besluit) (19)

- `public.rout_handle_available(p_namespace handle_namespace, p_handle text)`
- `public.rout_admin_trust_mandate_set(p_id uuid, p_action text)`
- `public.rout_admin_trust_objection_decide(p_id uuid, p_uphold boolean)`
- `public.rout_admin_trust_objections()`
- `public.rout_public_identity_tiers(p_user_id uuid)`
- `public.rout_public_partner_attestations()`
- `public.rout_public_workspace_relme(p_slug text)`
- `vault_enclave.anon_booking_check(p_tree_id text, p_nullifier bytea)`
- `vault_enclave.anon_caller()`
- `vault_enclave.anon_capacity_open(p_tree_id text, p_pool_id text, p_commitment bytea, p_proof bytea)`
- `vault_enclave.anon_host_chain(p_key_id text)`
- `vault_enclave.anon_host_key_init(p_proof uuid, p_key_id text, p_anchor_pk bytea, p_anchor_signer_pk bytea, p_anchor_sig bytea, p_state bytea, p_tree_id text, p_root_signer_pk bytea, p_genesis_sig bytea)`
- `vault_enclave.anon_host_key_retire(p_proof uuid, p_key_id text)`
- `vault_enclave.anon_ledger_append(p_tree text, p_kind text, p_pool text, p_pool_step bigint, p_take bytea, p_rem bytea, p_proof bytea, p_nf bytea, p_ps bytea)`
- `vault_enclave.anon_merge_host(p_primary uuid, p_secondary uuid)`
- `vault_enclave.anon_pseudonym_invalidate(p_tree_id text, p_pseudonym bytea, p_reason text)`
- `vault_enclave.anon_purge_host(p_user uuid)`
- `vault_enclave.anon_retire_chain(p_key_id text)`
- `vault_enclave.anon_stepup(p_caller uuid, p_proof uuid)`

### D policy/trigger/constraint-helper zonder app-aanroeper (rout_app-EXECUTE nodig) (20)

- `public.disclosure_chain_insert()`
- `public.disclosure_head_advance()`
- `public.enforce_workspace_slug_suffix()`
- `public.grant_early_verified_promo()`
- `public.handle_new_user()`
- `public.handle_registry_sync_aliases()`
- `public.handle_registry_sync_profiles()`
- `public.rout_accessible_tracked_qr_ids()`
- `public.rout_booking_ledger_capture()`
- `public.rout_booking_ledger_payload_capture()`
- `public.rout_caller_is_admin()`
- `public.rout_current_username()`
- `public.rout_enforce_root_handle_policy()`
- `public.rout_is_workspace_member(ws uuid)`
- `public.rout_physical_key_audit()`
- `public.rout_workspace_claimable(ws uuid)`
- `public.rout_ws_group_member_revoke()`
- `public.workspace_members_trust_mandates()`
- `public.workspaces_trust_domain_changed()`
- `vault_enclave.recovery_v4_replay(p_caller uuid, p_key text, p_op text, p_digest bytea)`

### E app-entry met caller-check in de body (148)

- `public.execute_account_merge(p_ticket_digest text, p_code_digest text, p_keep_handle text, p_keep_design text)`
- `public.rout_accept_workspace_invites(p_email text)`
- `public.rout_admin_bootstrap_claim(p_token_hash text)`
- `public.rout_admin_grant_owner()`
- `public.rout_admin_grants_list()`
- `public.rout_admin_permission_set(p_target uuid, p_permission text, p_granted boolean)`
- `public.rout_admin_profiles_private()`
- `public.rout_admin_trust_evidence_decide(p_id uuid, p_approve boolean, p_code text, p_sudo_ref bytea)`
- `public.rout_admin_trust_evidence_open(p_id uuid, p_sudo_ref bytea)`
- `public.rout_admin_trust_reviews()`
- `public.rout_agent_audit_log(p_workspace_id uuid, p_user_id uuid, p_client_id text, p_action text, p_target_table text, p_target_id text, p_previous jsonb, p_new jsonb)`
- `public.rout_agent_audit_revert_workspace(p_workspace_id uuid)`
- `public.rout_agent_claim_preview(p_token_hash text)`
- `public.rout_agent_provision_workspace(p_client_id text, p_name text, p_slug text, p_description text, p_token_hash text)`
- `public.rout_audit_actions()`
- `public.rout_audit_search(p_admin_email text, p_action text, p_actions text[], p_search text, p_from timestamp with time zone, p_to timestamp with time zone, p_cursor_at timestamp with time zone, p_cursor_id uuid, p_offset integer, p_limit integer)`
- `public.rout_audit_write(p_action text, p_target uuid, p_label text, p_notes text)`
- `public.rout_audit_write(p_event_type text, p_user text, p_actor text, p_ip_hash text, p_ua_hash text, p_payload jsonb)`
- `public.rout_auth_secrets_clear()`
- `public.rout_booking_host_key_publish(p_host_ref uuid, p_kid text, p_public_key text, p_sealed_seed text, p_key_id text, p_replace boolean)`
- `public.rout_broadcast_event_allowed(p_owner uuid, p_event uuid, p_space text)`
- `public.rout_claim_agent_workspace(p_token_hash text)`
- `public.rout_claim_agent_workspace_v2(p_hash text)`
- `public.rout_claim_verified_root_handle(p_handle text, p_copy_links boolean, p_hide_alias boolean)`
- `public.rout_entitlement_redeem_plus(p_user uuid, p_workspace uuid)`
- `public.rout_ephemeral_vault_commit(p_vault_id uuid, p_vault_hash text, p_name text, p_slug text, p_blob text, p_key_id text)`
- `public.rout_ephemeral_vault_read(p_vault_id uuid)`
- `public.rout_gift_card_activate(p_gift uuid, p_reference text, p_max_redemptions integer, p_expires_at timestamp with time zone, p_paid_cents integer)`
- `public.rout_gift_card_create(p_code text, p_amount integer, p_purchaser_user_id uuid, p_purchaser_email text, p_purchaser_name text, p_recipient_email text, p_recipient_name text, p_message text, p_design text, p_physical boolean, p_ship_name text, p_ship_line1 text, p_ship_postal_code text, p_ship_city text, p_ship_country text)`
- `public.rout_gift_card_mine()`
- `public.rout_gift_card_recipient(p_code text)`
- `public.rout_gift_shipment_update(p_gift uuid, p_status text, p_tracking text)`
- `public.rout_gift_shipments(p_open_only boolean)`
- `public.rout_has_role(p_user uuid, p_role text)`
- `public.rout_inquiry_resolve(p_id uuid, p_action text)`
- `public.rout_integration_switch_set(p_provider text, p_mode text, p_note text)`
- `public.rout_integration_switches_admin_list()`
- `public.rout_is_admin_member(p_user uuid)`
- `public.rout_kyc_attest(p_provider text, p_nullifiers text[], p_anchor_kinds text[], p_is_real_human boolean, p_has_legal_identity boolean, p_jurisdiction text, p_age_floor smallint)`
- `public.rout_my_age_floor()`
- `public.rout_my_identity_claims()`
- `public.rout_oauth_admin_app_decide(p_id uuid, p_action text)`
- `public.rout_oauth_admin_apps()`
- `public.rout_oauth_client_code_stats(p_client text)`
- `public.rout_oauth_client_consent_count(p_client text)`
- `public.rout_oauth_code_issue(p_code_hash text, p_client text, p_redirect text, p_scopes text[], p_challenge text, p_nonce text, p_acr text, p_rich boolean, p_ttl_seconds integer)`
- `public.rout_oauth_consent_grant(p_client text, p_scopes text[])`
- `public.rout_oauth_debug_activity(p_clients text[])`
- `public.rout_oauth_debug_list(p_client text, p_errors_only boolean)`
- `public.rout_oauth_email_webhook_targets(p_clients text[])`
- `public.rout_oauth_test_user_add(p_client text, p_identifier text, p_max integer)`
- `public.rout_oauth_test_user_remove(p_client text, p_identifier text)`
- `public.rout_oauth_test_users_list(p_client text)`
- `public.rout_oauth_user_may_use(p_client text)`
- `public.rout_oauth_verification_latest(p_client text)`
- `public.rout_oauth_verification_pending()`
- `public.rout_oauth_verification_request(p_client text, p_note text)`
- `public.rout_oauth_verification_review(p_request uuid, p_approve boolean)`
- `public.rout_omni_media(p_path text, p_viewer uuid)`
- `public.rout_pair_factory_card(hid uuid, proof_hash text, serial text)`
- `public.rout_phone_admin_approve(p_code_id uuid)`
- `public.rout_phone_code_cancel(p_user uuid)`
- `public.rout_phone_code_issue(p_user uuid, p_phone_hash text, p_phone_enc text, p_last4 text, p_code_hash text, p_expires_at timestamp with time zone)`
- `public.rout_phone_code_verify(p_user uuid, p_code_hash text)`
- `public.rout_phone_pending_list(p_limit integer)`
- `public.rout_pricing_set(p_base integer, p_card integer, p_bunq integer, p_sepa integer, p_min_donation integer)`
- `public.rout_profile_export_mine()`
- `public.rout_profile_private_mine()`
- `public.rout_profile_referred_mine()`
- `public.rout_promo_admin_list(p_limit integer)`
- `public.rout_promo_admin_save(p_code text, p_label text, p_percent integer, p_amount integer, p_max_discount integer, p_max_redemptions integer, p_expires_at timestamp with time zone, p_overwrite boolean)`
- `public.rout_promo_admin_terms(p_code text)`
- `public.rout_promo_event(p_code text, p_event text, p_detail text)`
- `public.rout_prune_avatar_uploads(p_prefix text, p_keep integer)`
- `public.rout_psp_delete(p_provider text)`
- `public.rout_psp_save(p_provider text, p_ciphertext text, p_iv text, p_last4 text, p_mode text, p_publishable_key text)`
- `public.rout_qa_mute_by_message(p_message_id uuid, p_muter_net text)`
- `public.rout_qa_my_mutes()`
- `public.rout_qa_submit(p_handle text, p_space text, p_body text, p_device_base text, p_acct_base text, p_abuse_now text, p_abuse_prev text, p_masked boolean)`
- `public.rout_qa_unmute(p_action_id uuid)`
- `public.rout_record_my_age_floor(p_age_floor smallint, p_parent_email text, p_token_hash text)`
- `public.rout_recovery_ceremony_delete()`
- `public.rout_recovery_ceremony_get_v2()`
- `public.rout_recovery_ceremony_login_key()`
- `public.rout_recovery_ceremony_status_v2()`
- `public.rout_recovery_request_approve(p_id uuid, p_note text, p_token_hash text)`
- `public.rout_recovery_request_deny(p_id uuid, p_note text)`
- `public.rout_recovery_requests_list()`
- `public.rout_resolve_account(p_identifier text)`
- `public.rout_resolve_member(p_identifier text)`
- `public.rout_security_code_consume(p_user uuid, p_purpose text, p_code_hash text)`
- `public.rout_security_code_issue(p_user uuid, p_purpose text, p_code_hash text, p_ttl_minutes integer)`
- `public.rout_showcase_replace(p_handles text[])`
- `public.rout_sign_request_create(p_ciphertext bytea, p_days integer, p_min_read integer)`
- `public.rout_sign_request_mark_signed(p_id uuid, p_source_sha256 text, p_binding text, p_digest text, p_signed bytea)`
- `public.rout_sign_request_open(p_id uuid)`
- `public.rout_sign_request_revoke(p_id uuid)`
- `public.rout_sign_requests_mine()`
- `public.rout_support_create(p_level smallint, p_rail text, p_amount integer, p_ogm text, p_access_hash text)`
- `public.rout_support_mine()`
- `public.rout_transfer_owner_address(p_transfer uuid)`
- `public.rout_transfers_for_email(p_email text)`
- `public.rout_trust_attest_domain(p_ws uuid, p_kind text, p_nonce text, p_evidence bytea)`
- `public.rout_trust_attest_entity(p_ws uuid, p_kind text, p_nullifier bytea, p_country text, p_evidence bytea, p_public_name text)`
- `public.rout_trust_domain_challenge(p_ws uuid)`
- `public.rout_trust_events_verify()`
- `public.rout_trust_evidence_submit(p_id uuid, p_ws uuid, p_subject text, p_kind text, p_sha256 bytea, p_mime text, p_size integer, p_ciphertext bytea, p_nullifier bytea, p_country text, p_public_name text)`
- `public.rout_trust_evidence_withdraw(p_id uuid)`
- `public.rout_trust_manage(p_ws uuid)`
- `public.rout_trust_mandate_declare(p_ws uuid, p_statement text, p_digest bytea, p_signature text, p_kid text)`
- `public.rout_trust_revoke_entity(p_ws uuid)`
- `public.rout_trust_work_email_confirm(p_ws uuid, p_code_hash bytea)`
- `public.rout_trust_work_email_start(p_ws uuid, p_email_hash bytea, p_code_hash bytea)`
- `public.rout_user_role_ensure_member()`
- `public.rout_vci_mine()`
- `public.rout_vci_offer_create(p_config text, p_code_hash text, p_tx_hash text)`
- `public.rout_vci_revoke(p_idx bigint)`
- `public.rout_vp_attach_ref(p_id uuid, p_provider_ref text)`
- `public.rout_vp_expire_own_open_stripe()`
- `public.rout_vp_fail_own(p_id uuid)`
- `public.rout_vp_open(p_provider text, p_amount integer, p_donation integer, p_plan text, p_reference text)`
- `public.rout_vp_reprice(p_id uuid, p_amount integer, p_donation integer, p_plan text)`
- `public.rout_vp_request_create(p_label text, p_nonce text, p_state text, p_dcql jsonb)`
- `public.rout_vp_request_mine(p_id uuid)`
- `public.rout_workspace_role(ws uuid)`
- `public.rout_ws_ask_save(p_ws uuid, p_enabled boolean)`
- `public.rout_ws_group_member_key(p_ws uuid, p_epoch integer)`
- `public.rout_ws_group_member_store(p_ws uuid, p_epoch integer, p_member uuid, p_member_ref uuid, p_kid text, p_envelope text)`
- `public.rout_ws_group_publish(p_ws uuid, p_epoch integer, p_public_key text, p_kid text)`
- `public.rout_ws_group_state(p_ws uuid)`
- `public.rout_ws_psp_delete(p_ws uuid, p_provider text)`
- `public.rout_ws_psp_save(p_ws uuid, p_provider text, p_ciphertext text, p_iv text, p_last4 text, p_mode text, p_publishable_key text)`
- `public.rout_ws_question_decline(p_question_id uuid)`
- `public.rout_ws_question_list(p_ws uuid)`
- `public.rout_ws_question_publish(p_question_id uuid, p_question_text text, p_answer_text text)`
- `public.rout_ws_question_reply(p_question_id uuid, p_envelope text, p_hash bytea)`
- `public.rout_ws_support_get(p_ws uuid)`
- `public.rout_ws_support_save(p_ws uuid, p_enabled boolean, p_iban text, p_account_name text, p_presets integer[], p_allow_custom boolean, p_min integer, p_message text, p_psp_enabled boolean)`
- `public.wallet_credit(_user_id uuid, _amount_cents integer, _kind text, _description text, _reference text)`
- `public.wallet_debit(_user_id uuid, _amount_cents integer, _description text, _reference text)`
- `vault_enclave.anon_booking_record(p_tree_id text, p_head bigint, p_root bytea, p_root_sig bytea, p_nullifier bytea, p_pseudonym bytea, p_credential_epoch bigint, p_presentation bytea, p_pool_id text, p_pool_step bigint, p_take_commitment bytea, p_remaining_commitment bytea, p_capacity_proof bytea)`
- `vault_enclave.anon_host_device_register(p_proof uuid, p_device_id text, p_key_id text, p_anchor_pk bytea, p_anchor_signer_pk bytea, p_anchor_sig bytea, p_state bytea, p_tree_id text, p_root_signer_pk bytea, p_genesis_sig bytea, p_credential_id text, p_algorithm integer, p_authenticator_data bytea, p_client_data_json bytea, p_passkey_sig bytea)`
- `vault_enclave.anon_host_device_revoke(p_proof uuid, p_device_id text)`
- `vault_enclave.anon_host_devices_mine()`
- `vault_enclave.anon_host_key_advance(p_key_id text, p_ver bigint, p_from bigint, p_to bigint, p_next_pk bytea, p_link_sig bytea, p_state bytea)`
- `vault_enclave.anon_host_key_state(p_key_id text)`
- `vault_enclave.anon_host_passkey(p_credential_id text)`
- `vault_enclave.anon_ledger(p_tree_id text, p_after bigint, p_limit integer)`

### F token-gebonden app-entry (token/hash in argumenten) (76)

- `public.manage_short_link(_token text, _action text, _target_url text, _is_active boolean, _expires_at timestamp with time zone, _slug text)`
- `public.rotate_oauth_refresh(old_hash text, target_client text, new_hash text)`
- `public.rout_agent_sandbox_context(p_key_hash text)`
- `public.rout_agent_sandbox_patch_draft(p_key_hash text, p_fields jsonb, p_prefs jsonb)`
- `public.rout_agent_sandbox_provision(p_key_hash text, p_name text, p_slug text, p_description text, p_token_hash text, p_code_hash text, p_draft jsonb)`
- `public.rout_agent_sandbox_register(p_key_hash text, p_pow_hash text, p_ip_bucket text, p_agent_name text)`
- `public.rout_agent_sandbox_set_apps(p_key_hash text, p_apps jsonb)`
- `public.rout_agent_sandbox_state(p_key_hash text)`
- `public.rout_altcha_verify_and_burn(p_signature text, p_expires_at timestamp with time zone)`
- `public.rout_auth_secrets_purge(p_user uuid)`
- `public.rout_booking_create(p_event_type uuid, p_start timestamp with time zone, p_guest_name text, p_guest_email text, p_guest_timezone text, p_guest_note text, p_intake jsonb, p_hold uuid, p_hold_secret text)`
- `public.rout_booking_create_sealed(p_event_type uuid, p_start timestamp with time zone, p_guest_timezone text, p_payload_id uuid, p_copies jsonb, p_pow_nonce text, p_epoch integer, p_hold uuid, p_hold_secret text)`
- `public.rout_booking_guest_view(p_booking uuid, p_token text)`
- `public.rout_booking_hold(p_event_type uuid, p_start timestamp with time zone, p_client text, p_replace uuid, p_replace_secret text)`
- `public.rout_booking_hold_release(p_hold uuid, p_secret text)`
- `public.rout_contact_submission_create(p_name text, p_email text, p_subject text, p_message text, p_locale text, p_sender_hash text, p_portal_category text, p_category text, p_priority text, p_meta jsonb, p_attachment_key text, p_attachment_name text, p_attachment_size bigint, p_attachment_mime text)`
- `public.rout_dpop_jti_claim(p_jti_hash text, p_hold_seconds integer)`
- `public.rout_ephemeral_vault_create(p_vault_id uuid, p_key_hash text, p_vault_hash text, p_payload text)`
- `public.rout_forwarding_token_lookup(p_token text)`
- `public.rout_gift_card_public(p_code text)`
- `public.rout_ingest_token_owner(p_hash text)`
- `public.rout_inquiry_create_sealed(p_profile uuid, p_payload_id uuid, p_host_ref uuid, p_date date, p_time text, p_duration integer, p_title text, p_envelope text, p_hash bytea, p_pow_nonce text, p_epoch integer)`
- `public.rout_link_click_record(p_handle text, p_block_id text, p_label text, p_space text, p_visitor_hash text)`
- `public.rout_mastodon_app_put(p_instance text, p_redirect_uri text, p_client_id text, p_client_secret text)`
- `public.rout_merge_ticket_create(p_primary uuid, p_pin_hash text, p_token_hash text, p_ttl_minutes integer)`
- `public.rout_merge_ticket_find(p_hash text)`
- `public.rout_oauth_access_token_check(p_hash text, p_subject text, p_client text)`
- `public.rout_oauth_access_token_introspect(p_hash text, p_client text)`
- `public.rout_oauth_code_consume(p_code_hash text, p_client text, p_redirect text, p_verifier text)`
- `public.rout_oauth_refresh_token_introspect(p_hash text, p_client text)`
- `public.rout_oauth_token_revoke(p_hash text, p_client text)`
- `public.rout_parent_approve_consent(p_token_hash text)`
- `public.rout_parent_lookup(p_token_hash text)`
- `public.rout_parent_mark_payment(p_token_hash text)`
- `public.rout_parent_request_payment(p_user_id uuid, p_token_hash text, p_details jsonb)`
- `public.rout_parent_set_qa_level(p_token_hash text, p_level qa_permission_level)`
- `public.rout_phone_inbound_candidate(p_phone_hash text)`
- `public.rout_phone_inbound_confirm(p_code_id uuid, p_phone_hash text, p_code_hash text)`
- `public.rout_pow_spend(p_hash text, p_scope text, p_expires_at timestamp with time zone)`
- `public.rout_promo_lookup(p_code text)`
- `public.rout_promo_redeem(p_code text)`
- `public.rout_protocol_append(p_stream text, p_seq bigint, p_prev text, p_hash text, p_author text, p_kind text, p_cap_id text, p_event jsonb)`
- `public.rout_record_signup_age(p_email text, p_dob date, p_parent_email text, p_token_hash text)`
- `public.rout_record_signup_age_floor(p_email text, p_age_floor smallint, p_parent_email text, p_token_hash text)`
- `public.rout_recovery_token_consume(p_token_hash text)`
- `public.rout_recovery_token_resolve(p_token_hash text)`
- `public.rout_signin_throttle_failures(p_identity_hash text)`
- `public.rout_stateless_otp_issue(p_kind text, p_key text, p_code_hash text, p_payload text, p_ttl_sec integer)`
- `public.rout_stateless_otp_verify(p_kind text, p_key text, p_code text)`
- `public.rout_subscriber_confirm(p_token_hash text)`
- `public.rout_subscriber_join(p_handle text, p_hash text, p_ciphertext text, p_iv text, p_confirm_hash text, p_unsubscribe_hash text, p_locale text)`
- `public.rout_subscriber_unsubscribe(p_token_hash text)`
- `public.rout_support_by_access(p_id uuid, p_access_hash text)`
- `public.rout_support_mark_paid(p_id uuid, p_amount integer, p_confirmed_via text, p_tx_hash text, p_index bigint, p_leaf text, p_nodes jsonb, p_root text, p_kid text, p_sig_ed text, p_sig_pq text, p_receipt jsonb)`
- `public.rout_support_set_provider_ref(p_id uuid, p_access_hash text, p_ref text)`
- `public.rout_support_store_credential(p_donation uuid, p_jti_hash text, p_ct text, p_iv text, p_presentation text, p_expires timestamp with time zone)`
- `public.rout_transfer_by_token(p_hash text)`
- `public.rout_vci_issue(p_token_hash text, p_jti_hash text, p_days integer)`
- `public.rout_vci_redeem(p_code_hash text, p_tx_hash text, p_token_hash text)`
- `public.rout_visit_seen_recently(p_hash text, p_handle text, p_space text)`
- `public.rout_ws_answer_fetch(p_token_hash bytea)`
- `public.rout_ws_question_create(p_slug text, p_payload_id uuid, p_epoch integer, p_envelope text, p_hash bytea, p_pow_nonce text, p_epoch_bucket integer, p_guest_public_key text, p_token_hash bytea)`
- `public.short_link_stats(_token text)`
- `vault_enclave.activate_member_card(p_tap_ref text, p_activation_hash bytea)`
- `vault_enclave.auth_pow_consume(p_id uuid, p_nonce bytea, p_purpose text, p_scope_digest bytea)`
- `vault_enclave.begin_sdm_tap(p_fleet_id uuid, p_uid_hash bytea, p_picc_data bytea, p_cmac bytea)`
- `vault_enclave.recovery_v4_begin(p_idem text, p_ver bigint, p_kind text, p_policy text, p_proof uuid, p_ceremony uuid, p_generation integer, p_pending_root bytea, p_shard_user_kek bytea, p_shard_server bytea, p_shard_paper bytea, p_shard_card bytea, p_commit_user_kek bytea, p_commit_server bytea, p_commit_paper bytea, p_commit_card bytea)`
- `vault_enclave.recovery_v4_commit(p_idem text, p_ver bigint, p_ceremony uuid, p_proof uuid, p_sealed_root bytea)`
- `vault_enclave.recovery_v4_remove(p_idem text, p_ver bigint, p_proof uuid)`
- `vault_enclave.recovery_v4_server_share(p_proof uuid)`
- `vault_enclave.register_sdm_batch_cards(p_batch_id uuid, p_uid_hashes bytea[], p_activation_hashes bytea[])`
- `vault_enclave.register_step_up_proof(p_proof_id uuid, p_method text)`
- `vault_enclave.remove_pake_registration(p_step_up_proof_id uuid)`
- `vault_enclave.retrieve_opaque_token(p_token_ref text, p_step_up_verified boolean, p_step_up_proof_id uuid)`
- `vault_enclave.store_opaque_token(p_token_type text, p_encrypted_payload bytea)`
- `vault_enclave.store_pake_registration(p_lookup bytea, p_credential_id bytea, p_record bytea, p_setup_kid bytea, p_step_up_proof_id uuid)`

### G read-only app-entry zonder caller-check (121)

- `public.contact_submissions_recent_count(_sender_hash text, _window_minutes integer)`
- `public.email_freeze_owner(token_hash text)`
- `public.enforce_short_link_limits()`
- `public.get_public_profile(_username text)`
- `public.is_handle_available(_username text)`
- `public.public_app_credentials(p_handle text)`
- `public.read_public_events(p_slug text, p_space text, p_handle text)`
- `public.read_public_fediverse(p_user uuid)`
- `public.read_public_feedback(p_slug text, p_space text, p_handle text)`
- `public.resolve_short_link(_slug text)`
- `public.rout_admin_email_eligible(p_email text)`
- `public.rout_admin_permissions_of(p_user uuid)`
- `public.rout_alias_jobs_pending(p_limit integer)`
- `public.rout_alias_queue_summary()`
- `public.rout_altcha_store_ready()`
- `public.rout_anon_booking_merge(p_primary uuid, p_secondary uuid)`
- `public.rout_anon_booking_purge(p_user uuid)`
- `public.rout_any_admin()`
- `public.rout_audit_head(p_day date)`
- `public.rout_audit_write_system(p_action text, p_target uuid, p_label text, p_notes text)`
- `public.rout_booking_create(p_event_type uuid, p_start timestamp with time zone, p_guest_name text, p_guest_email text, p_guest_timezone text, p_guest_note text, p_intake jsonb)`
- `public.rout_booking_due_calendars(p_limit integer)`
- `public.rout_booking_event_host_keys(p_event_type uuid)`
- `public.rout_booking_host_free_held(p_host uuid, p_event_type uuid, p_start timestamp with time zone, p_block_start timestamp with time zone, p_block_end timestamp with time zone, p_capacity integer, p_hold uuid)`
- `public.rout_booking_ledger_entries(p_after bigint, p_limit integer)`
- `public.rout_booking_profile_host_key(p_profile uuid)`
- `public.rout_booking_public_constraints(p_id uuid, p_from timestamp with time zone, p_to timestamp with time zone, p_hold uuid)`
- `public.rout_booking_public_days(p_id uuid, p_from date, p_to date)`
- `public.rout_booking_public_event_type(p_id uuid)`
- `public.rout_booking_public_sessions(p_id uuid, p_from timestamp with time zone, p_to timestamp with time zone, p_hold uuid)`
- `public.rout_booking_public_type_for_handle(p_handle text, p_type uuid)`
- `public.rout_booking_stale_hosts(p_id uuid, p_max_age interval)`
- `public.rout_card_design(s text)`
- `public.rout_card_frozen(s text)`
- `public.rout_card_generation(u uuid)`
- `public.rout_card_status_by_hardware(hid uuid)`
- `public.rout_card_status_by_serial(s text)`
- `public.rout_didit_usage_count()`
- `public.rout_due_sunset_accounts()`
- `public.rout_enforce_alias_rename_cooldown()`
- `public.rout_entitlement_overrides(p_scope_type text, p_scope_id uuid)`
- `public.rout_handles_taken(p_namespace handle_namespace, p_handles text[])`
- `public.rout_identity_labels_get(p_ids text[])`
- `public.rout_kyc_attest(p_provider text, p_nullifiers text[], p_anchor_kinds text[], p_is_real_human boolean, p_has_legal_identity boolean, p_jurisdiction text)`
- `public.rout_mastodon_app_get(p_instance text, p_redirect_uri text)`
- `public.rout_migrated_workspace_for_handle(p_handle text, p_space text)`
- `public.rout_oauth_client_get(p_client text)`
- `public.rout_oauth_client_secret_hash(p_client text)`
- `public.rout_oauth_client_verified(p_client text)`
- `public.rout_oauth_consent_active(p_user uuid, p_client text, p_scope text)`
- `public.rout_oauth_signing_keys_list()`
- `public.rout_onboarding_draft_get(p_key text)`
- `public.rout_poll_tally(p_poll_key text)`
- `public.rout_presence_public(p_handle text, p_space text)`
- `public.rout_pricing_get()`
- `public.rout_profile_field_keys()`
- `public.rout_profile_notify_address(p_profile uuid, p_purpose text)`
- `public.rout_profile_qa_level(p_handle text)`
- `public.rout_protocol_head(p_stream text)`
- `public.rout_protocol_read(p_stream text, p_after bigint, p_limit integer)`
- `public.rout_protocol_revoked(p_stream text, p_ids text[])`
- `public.rout_psp_public_providers(p_user uuid)`
- `public.rout_psp_tip_credential(p_user uuid, p_provider text)`
- `public.rout_public_avatar(p_path text)`
- `public.rout_public_calendar(p_public_id text)`
- `public.rout_public_didit_member_count()`
- `public.rout_public_identity_badges(p_user_ids uuid[])`
- `public.rout_public_owner_is_minor(p_user_id uuid)`
- `public.rout_public_social_links(p_profile uuid)`
- `public.rout_public_status_active()`
- `public.rout_public_supporter_presentation(p_handle text)`
- `public.rout_public_treasury_ledger(p_limit integer)`
- `public.rout_public_treasury_siblings(p_index bigint)`
- `public.rout_public_treasury_summary()`
- `public.rout_public_workspace(p_slug text)`
- `public.rout_public_workspace_relme_verified(p_slug text)`
- `public.rout_public_workspace_trust(p_slug text)`
- `public.rout_public_ws_ask_key(p_slug text)`
- `public.rout_public_ws_faq(p_slug text)`
- `public.rout_public_ws_support(p_slug text)`
- `public.rout_purge_due(p_user uuid)`
- `public.rout_qa_public(p_handle text, p_space text)`
- `public.rout_referral_counts(p_inviter uuid)`
- `public.rout_reviewer_admin_id()`
- `public.rout_subscriber_platform_counts()`
- `public.rout_support_pending(p_ogm text, p_ref text)`
- `public.rout_telegram_contact_get(p_chat_id bigint)`
- `public.rout_trust_domain_sweep(p_limit integer)`
- `public.rout_user_is_minor(p_user_id uuid)`
- `public.rout_vp_find(p_reference text, p_provider_ref text)`
- `public.rout_vp_get(p_id uuid)`
- `public.rout_vp_paid_sequence(p_at timestamp with time zone)`
- `public.rout_vp_request_for_wallet(p_id uuid)`
- `public.rout_vp_sepa_candidates(p_amount integer)`
- `public.rout_weather_cache_read(p_key text)`
- `public.rout_webhook_delivery_due(p_limit integer)`
- `public.rout_workspace_atproto_did(p_slug text, p_domain text)`
- `public.rout_workspace_owner_pro_for_life(p_workspace uuid)`
- `public.rout_workspace_slug_for_domain(p_domain text)`
- `public.rout_workspace_slug_taken(p_slug text)`
- `public.rout_workspace_team(p_ws uuid)`
- `public.rout_ws_psp_tip_credential(p_slug text, p_provider text)`
- `public.rout_ws_support_norm(p text)`
- `public.signin_guard_status(_identity_hash text)`
- `public.workspace_may_drop_suffix(ws_plan text, ws uuid)`
- `public.workspace_slug_for_root_alias(h text)`
- `vault_enclave.anon_host_anchor_public(p_handle text)`
- `vault_enclave.list_sdm_batches()`
- `vault_enclave.list_sdm_stations()`
- `vault_enclave.member_card_factor()`
- `vault_enclave.my_passkey_attestations()`
- `vault_enclave.pake_login_denied(p_id uuid)`
- `vault_enclave.pake_registered(p_auth_user_id uuid)`
- `vault_enclave.pake_registration_for_login(p_lookup bytea)`
- `vault_enclave.pake_setup_active()`
- `vault_enclave.pending_card_step_up()`
- `vault_enclave.recovery_v4_material(p_pending boolean)`
- `vault_enclave.recovery_v4_status()`
- `vault_enclave.sdm_tap_fleet_keys()`
- `vault_enclave.server_key_active()`
- `vault_enclave.server_key_get(p_kid bytea)`

### H schrijvend, geld/ledger, zonder caller-check (12)

- `public.claim_referral(p_referrer text)`
- `public.rout_booking_confirm_paid(p_booking uuid, p_session text)`
- `public.rout_entitlement_grant_early_verified(p_user uuid)`
- `public.rout_gift_card_mark_delivered(p_gift uuid, p_invoice text)`
- `public.rout_referral_claim(p_inviter uuid, p_invitee uuid)`
- `public.rout_referral_mark_verified(p_invitee uuid)`
- `public.rout_sepa_review_queue(p_payment uuid, p_user uuid, p_reason text, p_reference text, p_amount integer, p_expected integer, p_payer_name text, p_holder_name text, p_match_score numeric, p_notes text)`
- `public.rout_vp_claim_paid(p_id uuid, p_provider_ref text)`
- `public.rout_vp_end_donation(p_id uuid)`
- `public.rout_vp_mark(p_id uuid, p_status text, p_provider_ref text)`
- `public.rout_vp_request_complete(p_id uuid, p_state text, p_status text, p_result jsonb)`
- `public.rout_vp_transfer_scan()`

### I schrijvend, auth/sessie, zonder caller-check (36)

- `public.rout_card_token_use(n text, exp timestamp with time zone)`
- `public.rout_hw_consume_challenge(hid uuid, nh text)`
- `public.rout_hw_issue_challenge(hid uuid, nh text)`
- `public.rout_hw_record_scan(hid uuid, ok boolean)`
- `public.rout_oauth_debug_log(p_client text, p_endpoint text, p_outcome text, p_error text, p_detail jsonb)`
- `public.rout_oauth_signing_key_retire_legacy(p_kid text)`
- `public.rout_oauth_signing_key_rotate(p_kid text, p_public jsonb, p_sealed text, p_iv text, p_fingerprint text, p_alg text)`
- `public.rout_oauth_signing_keys_wipe(p_kids text[])`
- `public.rout_recovery_request_file(p_email text, p_note text)`
- `public.rout_security_code_purge()`
- `public.signin_guard_record(_identity_hash text, _success boolean)`
- `vault_enclave.auth_pow_issue(p_purpose text, p_scope_digest bytea)`
- `vault_enclave.begin_card_step_up(p_scope text)`
- `vault_enclave.claim_card_step_up(p_intent_ref text)`
- `vault_enclave.complete_card_step_up(p_tap_ref text)`
- `vault_enclave.confirm_sdm_recovery(p_attempt_id uuid, p_picc_data bytea, p_cmac bytea, p_verified boolean, p_read_counter integer)`
- `vault_enclave.confirm_sdm_tap(p_attempt_id uuid, p_picc_data bytea, p_cmac bytea, p_verified boolean, p_read_counter integer)`
- `vault_enclave.consume_sdm_tap(p_tap_ref text, p_purpose text)`
- `vault_enclave.mark_sdm_batch_exported(p_batch_id uuid, p_station_id uuid)`
- `vault_enclave.pake_login_begin(p_id uuid, p_lookup bytea, p_state_sealed bytea)`
- `vault_enclave.pake_login_claim(p_id uuid)`
- `vault_enclave.pake_login_granted(p_id uuid)`
- `vault_enclave.record_passkey_attestation(p_credential_id text, p_fmt text, p_attested boolean, p_status_safe boolean, p_certified_l3 boolean, p_envelope bytea)`
- `vault_enclave.recovery_v4_abort(p_idem text, p_ceremony uuid)`
- `vault_enclave.recovery_v4_confirm_card(p_idem text, p_ver bigint, p_ceremony uuid, p_tap_ref text)`
- `vault_enclave.recovery_v4_expire_due()`
- `vault_enclave.recovery_v4_report_compromise(p_idem text, p_factor text)`
- `vault_enclave.register_pake_setup(p_kid bytea, p_envelope bytea)`
- `vault_enclave.register_sdm_batch(p_fleet_id uuid, p_sdm_ref text, p_label text)`
- `vault_enclave.register_sdm_card(p_sdm_ref text)`
- `vault_enclave.register_sdm_fleet_key(p_sdm_ref text)`
- `vault_enclave.register_sdm_station(p_label text, p_public_key bytea)`
- `vault_enclave.retire_sdm_station(p_station_id uuid)`
- `vault_enclave.retrieve_sdm_for_recovery(p_card_id uuid, p_picc_data bytea, p_cmac bytea)`
- `vault_enclave.revoke_member_cards()`
- `vault_enclave.store_pake_signup_registration(p_lookup bytea, p_credential_id bytea, p_record bytea, p_setup_kid bytea)`

### J schrijvend, workspace/admin, zonder caller-check (4)

- `public.rout_purge_unclaimed_agent_workspaces()`
- `public.rout_telegram_contact_forget(p_chat_id bigint)`
- `public.rout_trust_domain_report(p_id uuid, p_present boolean)`
- `public.rout_trust_maintenance()`

### K schrijvend, overig, zonder caller-check (44)

- `public.delete_account()`
- `public.log_qr_scan(_tracked_qr_id uuid, _device text, _country text, _browser text, _os text)`
- `public.rout_agent_audit_mark_reverted(p_log_id uuid)`
- `public.rout_alias_job_enqueue(p_user uuid, p_action text, p_payload jsonb, p_max_attempts integer)`
- `public.rout_alias_job_finish(p_id uuid, p_status text, p_attempts integer, p_error text)`
- `public.rout_alias_job_requeue_user(p_user uuid)`
- `public.rout_alias_jobs_retry_failed()`
- `public.rout_altcha_purge()`
- `public.rout_audit_purge_expired()`
- `public.rout_availability_claim_due(p_limit integer)`
- `public.rout_availability_enqueue(p_user uuid, p_reason text, p_delay_seconds integer, p_replace_reason boolean)`
- `public.rout_availability_retry(p_user uuid, p_attempts integer)`
- `public.rout_booking_release_expired(p_limit integer)`
- `public.rout_booking_release_hold(p_booking uuid)`
- `public.rout_booking_request_resolve(p_id uuid, p_action text)`
- `public.rout_booking_set_checkout(p_booking uuid, p_session text)`
- `public.rout_contact_submission_finish(p_id uuid, p_finish_token text, p_status text, p_error text)`
- `public.rout_didit_usage_bump(p_limit integer)`
- `public.rout_didit_usage_release()`
- `public.rout_forwarding_send_check(p_user uuid, p_recipient text, p_per_10min integer, p_per_day integer, p_per_recipient_day integer)`
- `public.rout_identity_label_put(p_account text, p_provider text, p_label text)`
- `public.rout_identity_records_purge(p_user uuid)`
- `public.rout_lead_capture_insert(p_handle text, p_name text, p_email text, p_message text)`
- `public.rout_merge_ticket_bind(p_ticket uuid, p_secondary uuid)`
- `public.rout_onboarding_draft_drop(p_key text)`
- `public.rout_onboarding_draft_put(p_key text, p_draft jsonb)`
- `public.rout_onboarding_drafts_purge(p_user uuid)`
- `public.rout_poll_vote(p_poll_key text, p_option integer, p_voter_key text)`
- `public.rout_profile_field_key_register(p_kid bytea, p_wrapped_key bytea, p_kek_id bytea)`
- `public.rout_protocol_dpop_spend(p_jkt text, p_jti text, p_expires_at timestamp with time zone)`
- `public.rout_purge_expired_ephemeral_vaults()`
- `public.rout_qa_maintenance()`
- `public.rout_security_event_write(p_user uuid, p_kind text, p_severity text, p_message text, p_details jsonb)`
- `public.rout_subscriber_sync_result(p_id uuid, p_ok boolean, p_error text)`
- `public.rout_telegram_contact_remember(p_chat_id bigint, p_phone_enc text)`
- `public.rout_weather_cache_lease(p_key text)`
- `public.rout_weather_cache_store(p_key text, p_state text)`
- `public.rout_webhook_delivery_enqueue(p_owner uuid, p_event_type text, p_payload jsonb)`
- `public.rout_webhook_delivery_result(p_id uuid, p_http_status integer, p_outcome text, p_delay_sec integer)`
- `public.rout_webhook_event_claim(p_id text, p_source text, p_kind text)`
- `public.rout_webhook_event_finish(p_id text, p_status text, p_result text, p_error text, p_http_status integer)`
- `public.rout_webhook_event_record(p_id text, p_source text, p_kind text, p_direction text, p_http_status integer, p_status text)`
- `public.submit_public_feedback(p_form uuid, p_rating integer, p_comment text, p_name text, p_consent boolean)`
- `vault_enclave.register_server_key(p_kid bytea, p_public_key bytea, p_wrapped_seed bytea, p_kek_id bytea)`


### L nieuw, systeem/admin-guard in de body (18)

- `public.rout_agent_budget_consume(p_user uuid, p_client text, p_kind text, p_limit integer, p_window_seconds integer)`
- `public.rout_audit_checkpoint_store(p_day date, p_last_id bigint, p_last_hash text, p_row_count bigint, p_signature text, p_signature_alg text, p_public_key text)`
- `public.rout_oauth_assertion_jti_claim(p_client text, p_jti_hash text, p_ttl_seconds integer)`
- `public.rout_oauth_cimd_cache_get(p_url text)`
- `public.rout_oauth_cimd_cache_put(p_url text, p_doc jsonb, p_negative boolean, p_ttl_seconds integer)`
- `public.rout_oauth_client_register_dynamic(p_kind text, p_client_id text, p_name text, p_logo_url text, p_homepage_url text, p_redirect_uris text[], p_scopes text[], p_metadata_url text)`
- `public.rout_oauth_client_register_dynamic_v2(p_kind text, p_client_id text, p_name text, p_logo_url text, p_homepage_url text, p_redirect_uris text[], p_scopes text[], p_metadata_url text, p_auth_method text, p_jwks jsonb)`
- `public.rout_oauth_device_create(p_device_hash text, p_user_hash text, p_client text, p_scopes text[], p_resource text, p_ttl_seconds integer, p_interval_seconds integer)`
- `public.rout_oauth_device_poll(p_device_hash text, p_client text)`
- `public.rout_oauth_jar_jti_claim(p_client text, p_jti_hash text, p_expires_at timestamp with time zone)`

- `public.rout_audit_outbox_pending()`
- `public.rout_audit_outbox_relay(p_limit integer)`
- `public.rout_zk_anchor_latest()`
- `public.rout_zk_anchor_record(p_day date, p_last_id bigint, p_last_hash text, p_disclosure_root text, p_entry_hash text, p_tlog_index bigint)`
- `public.rout_zk_blind_lookup(p_field text, p_index bytea, p_version integer)`
- `public.rout_zk_disclosure_heads()`
- `public.rout_zk_shred_begin(p_user uuid)`
- `public.rout_zk_shred_complete(p_user uuid)`

### M nieuw, caller-gebonden aan de sessie (15)

- `public.rout_agent_access_disabled(p_user uuid)`
- `public.rout_agent_kill_switch_get()`
- `public.rout_agent_kill_switch_set(p_disabled boolean)`
- `public.rout_oauth_code_issue_v2(p_code_hash text, p_client text, p_redirect text, p_scopes text[], p_challenge text, p_nonce text, p_acr text, p_rich boolean, p_ttl_seconds integer, p_resource text)`
- `public.rout_oauth_code_issue_v3(p_code_hash text, p_client text, p_redirect text, p_scopes text[], p_challenge text, p_nonce text, p_acr text, p_rich boolean, p_ttl_seconds integer, p_resource text, p_dpop_jkt text)`
- `public.rout_oauth_device_decide(p_user_hash text, p_approve boolean)`
- `public.rout_oauth_device_lookup(p_user_hash text)`
- `public.rout_session_binding_read(p_session_id uuid)`
- `public.rout_session_binding_write(p_session_id uuid, p_anchor_ip_hash text, p_anchor_ua_family text, p_drift_state text, p_reanchor boolean, p_mark_notified boolean)`

- `public.rout_audit_enqueue(p_event_type text, p_user text, p_actor text, p_ua_hash text, p_payload jsonb)`
- `public.rout_zk_blind_put(p_user uuid, p_field text, p_index bytea, p_version integer)`
- `public.rout_zk_key_get(p_user uuid)`
- `public.rout_zk_key_register(p_user uuid, p_key_name text, p_wrapped_dek text, p_key_version integer)`
- `public.rout_zk_sealed_get(p_user uuid, p_field text)`
- `public.rout_zk_sealed_put(p_user uuid, p_field text, p_ciphertext text)`

### N nieuw, token/hash-gebonden (12)

- `public.rotate_oauth_refresh_v2(old_hash text, target_client text, new_hash text)`
- `public.rotate_oauth_refresh_v3(old_hash text, target_client text, new_hash text)`
- `public.rotate_oauth_refresh_v4(old_hash text, target_client text, new_hash text, new_sealed text, presented_jkt text, presented_resource text, grace_seconds integer)`
- `public.rout_agent_idempotency_claim(p_scope_hash text, p_key_hash text, p_request_hash text)`
- `public.rout_agent_idempotency_complete(p_scope_hash text, p_key_hash text, p_sandbox_id uuid, p_workspace_id uuid, p_slug text, p_expires_at timestamp with time zone)`
- `public.rout_agent_idempotency_release(p_scope_hash text, p_key_hash text)`
- `public.rout_agent_sandbox_register_v2(p_key_hash text, p_pow_hash text, p_network_bucket text, p_egress_bucket text, p_lane text, p_agent_name text)`
- `public.rout_agent_sandbox_rotate_claim(p_key_hash text, p_token_hash text, p_code_hash text, p_draft jsonb)`
- `public.rout_oauth_code_consume_v2(p_code_hash text, p_client text, p_redirect text, p_verifier text)`
- `public.rout_oauth_code_consume_v3(p_code_hash text, p_client text, p_redirect text, p_verifier text)`
- `public.rout_pat_authenticate(p_key_id text, p_secret_hash text)`
- `public.rout_auth_lockout(p_action text, p_factor text, p_subject text, p_challenge_hash text, p_invalidate_hashes text[])`
