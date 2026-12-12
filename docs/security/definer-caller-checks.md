# SECURITY DEFINER caller-checks — vervolg op de inventaris (S1)

Basis: `definer-inventory.md` (560 definers op main `44c2a906`), na 0311
(systeem-only revoke), 0312 (PUBLIC-revoke) en 0313 (11 cron-definers).
Resterend schrijvend zonder caller-check/token-binding volgens de
inventaris: 86 (H 11 + I 34 + J 2 + K 39). Bij body-inspectie bleek een
deel al gebonden via helpers die de inventaris-regex miste
(`vault_enclave.caller_user_id`, `auth.uid`, `rout_workspace_role`,
`rout_identity_account_visible`, tap-/state-/sessie-digests,
`rout_purge_due`). Die functies zijn niet herschreven; hun binding wordt
per domein in een test op de marker in de body gepind.

Guard-semantiek voor de nieuw bewaakte functies (zelfde patroon als
0313): geen `rout.current_user_id`-context = systeem-pad (cron, webhook,
provider-callback; in de app al geauthenticeerd); context aanwezig =
alleen zelf/eigenaar/admin, anders `42501`. Callers die legitiem vanuit
een sessie een systeem-actie starten maken hun context expliciet leeg
(`withDbContext({ userId: null, workspaceId: null })`).

Restrisico: een context-loze `rout_app`-compromittering kan bewaakte
functies nog aanroepen. Dat sluit pas de rol-splitsing: systeem-definers
naar `rout_system`-grants en `rout_app`-EXECUTE intrekken (vervolg op
0309/0311), zodra `ROUT_DB_ROLE_SPLIT` in productie aan staat.
Publiek-begrensde functies zijn anoniem by design; hun binding is de
cap/validatie in de body plus app-rate-limiting, geen caller-check.

## 0315 — geld/ledger (klasse H)

| Functie | Actie | Binding |
|---|---|---|
| `public.claim_referral` | already-caller | auth.uid() is de invitee; alleen eigen profiel |
| `public.rout_booking_confirm_paid` | already-token | stripe_checkout_session_id moet matchen, status pending_payment |
| `public.rout_entitlement_grant_early_verified` | guard-self | alleen zelf/systeem/admin; verified-check in body |
| `public.rout_gift_card_mark_delivered` | guard-owner | koper/systeem/admin, alleen vanuit paid |
| `public.rout_referral_claim` | guard-self | invitee is de caller (of systeem/admin), 24u-venster in body |
| `public.rout_referral_mark_verified` | guard-self | invitee zelf/systeem/admin |
| `public.rout_sepa_review_queue` | guard-sys | bank-webhook/systeem of admin; caller context-loos gemaakt |
| `public.rout_vp_claim_paid` | guard-owner | eigenaar/systeem/admin (webhook-pad context-loos) |
| `public.rout_vp_end_donation` | guard-owner | eigenaar/systeem/admin |
| `public.rout_vp_mark` | guard-owner | eigenaar/systeem/admin |
| `public.rout_vp_request_complete` | already-token | state moet matchen, pending + niet verlopen |

## 0316 — auth/sessie (klasse I)

| Functie | Actie | Binding |
|---|---|---|
| `public.rout_card_token_use` | public-bound | nonce-formaat + 60s-venster, single-use insert, audit |
| `public.rout_hw_consume_challenge` | already-token | nonce_hash van uitgegeven challenge (30s) voor deze hardware |
| `public.rout_hw_issue_challenge` | public-bound | alleen actieve kaart, hash-formaat, 30s TTL, conflict=noop |
| `public.rout_hw_record_scan` | guard-owner-join | kaarteigenaar/systeem/admin |
| `public.rout_oauth_debug_log` | guard-sys | systeem/admin; caller context-loos gemaakt (fire-and-forget) |
| `public.rout_oauth_signing_key_retire_legacy` | guard-sys | systeem/admin; runSystemQuery-pad context-loos gemaakt |
| `public.rout_oauth_signing_key_rotate` | guard-sys | systeem/admin; runSystemQuery-pad context-loos gemaakt |
| `public.rout_oauth_signing_keys_wipe` | guard-sys | systeem/admin; runSystemQuery-pad context-loos gemaakt |
| `public.rout_recovery_request_file` | public-bound | uniform antwoord, alleen account zonder passkey, conflict=noop |
| `public.signin_guard_record` | guard-sys (0321) | was browser-RPC; nu systeem/admin-only, success-clear server-side na bewezen login, hash-formaat exact sha256-hex |
| `vault_enclave.auth_pow_issue` | public-bound | purpose-allowlist, scope-digest, adaptieve bits + caps in body |
| `vault_enclave.begin_card_step_up` | already-caller | caller_user_id + eigen actieve kaart |
| `vault_enclave.claim_card_step_up` | already-caller | caller_user_id + intent-digest van eigen intent |
| `vault_enclave.complete_card_step_up` | already-caller | caller_user_id + eigen open intent + tap-grant |
| `vault_enclave.confirm_sdm_recovery` | already-token | tap_digest (picc||cmac) + counter strikt stijgend + 60s |
| `vault_enclave.confirm_sdm_tap` | already-token | tap_digest (picc||cmac) + counter strikt stijgend + 60s |
| `vault_enclave.consume_sdm_tap` | already-caller | grant-digest single-use; owned purposes eisen caller=eigenaar |
| `vault_enclave.mark_sdm_batch_exported` | already-caller | caller moet admin-member zijn |
| `vault_enclave.pake_login_begin` | public-bound | lookup-digest, max 5 open per lookup, 60s TTL |
| `vault_enclave.pake_login_claim` | already-token | handshake-uuid als capability, single-claim, 60s |
| `vault_enclave.pake_login_granted` | already-token | handshake-uuid + claimed-state binnen 30s |
| `vault_enclave.record_passkey_attestation` | already-caller | caller + eigen verse passkey (<10 min) |
| `vault_enclave.recovery_v4_abort` | already-caller | caller_user_id + eigen pending ceremonie + idempotency |
| `vault_enclave.recovery_v4_confirm_card` | already-caller | caller_user_id + eigen ceremonie + tap-grant |
| `vault_enclave.recovery_v4_report_compromise` | already-caller | caller_user_id, alleen eigen vault |
| `vault_enclave.register_pake_setup` | already-caller | caller + envelop verzegeld naar actieve server-key, conflict=noop |
| `vault_enclave.register_sdm_batch` | already-caller | admin-caller + eigen sdm-token |
| `vault_enclave.register_sdm_card` | already-caller | caller + eigen sdm-token |
| `vault_enclave.register_sdm_fleet_key` | already-caller | admin-caller + eigen sdm-token |
| `vault_enclave.register_sdm_station` | already-caller | admin-caller |
| `vault_enclave.retire_sdm_station` | already-caller | admin-caller |
| `vault_enclave.retrieve_sdm_for_recovery` | already-token | tap-data + lockout na 3 failures; CMAC-verificatie in app |
| `vault_enclave.revoke_member_cards` | already-caller | caller_user_id, alleen eigen kaarten/intents |
| `vault_enclave.store_pake_signup_registration` | already-caller | caller = verse identiteit (<15 min, geen passkey/profiel) |

## 0317 — workspace/admin + booking/agent/jobs (klasse J/K)

| Functie | Actie | Binding |
|---|---|---|
| `public.rout_telegram_contact_forget` | guard-sys | bot-webhook/systeem of admin; caller context-loos gemaakt |
| `public.rout_telegram_contact_remember` | guard-sys | bot-webhook/systeem of admin; caller context-loos gemaakt |
| `public.rout_trust_domain_report` | guard-sys | attestatie-cron/systeem of admin; caller context-loos gemaakt |
| `public.delete_account` | already-caller | auth.uid() verplicht, alleen eigen rijen |
| `public.rout_agent_audit_mark_reverted` | already-caller | workspace owner/admin via rout_workspace_role |
| `public.rout_alias_job_enqueue` | guard-self | zelf/systeem/admin |
| `public.rout_alias_job_finish` | guard-owner | job-eigenaar/systeem/admin (cron context-loos) |
| `public.rout_alias_job_requeue_user` | guard-self | zelf/systeem/admin |
| `public.rout_availability_enqueue` | guard-self | zelf/systeem/admin; cross-host enqueue in app context-loos gemaakt |
| `public.rout_availability_retry` | guard-self | zelf/systeem/admin (cron) |
| `public.rout_booking_release_hold` | guard-owner | host/systeem/admin; gast-pad context-loos, cron-sweep via 0313 |
| `public.rout_booking_request_resolve` | guard-owner | profiel-eigenaar/systeem/admin; token-route context-loos |
| `public.rout_booking_set_checkout` | guard-owner | host/systeem/admin; gast-checkout context-loos, sessie-formaat + alleen als leeg |
| `public.rout_forwarding_send_check` | guard-self | zelf/systeem/admin; limieten in body |
| `public.rout_identity_label_put` | already-caller | rout_identity_account_visible: admin of eigen account, geen context = false |
| `public.rout_identity_records_purge` | already-token | rout_purge_due: purge-context + vervaldatum in DB |
| `public.rout_merge_ticket_bind` | guard-self | secondary zelf/systeem/admin; ticket-venster in body |
| `public.rout_onboarding_drafts_purge` | already-token | rout_purge_due: purge-context + vervaldatum in DB |
| `public.rout_profile_field_key_register` | bootstrap-bound | alleen als ring leeg is, conflict=noop, audit; verse deploy bootstrap |
| `public.rout_webhook_delivery_enqueue` | guard-self | eigenaar/systeem/admin |
| `public.rout_webhook_delivery_result` | guard-owner-join | endpoint-eigenaar/systeem/admin (delivery-cron context-loos) |

## 0318 — publiek/systeem overig (klasse K)

| Functie | Actie | Binding |
|---|---|---|
| `public.log_qr_scan` | public-bound | cap 60 scans/minuut per QR, velden afgekapt |
| `public.rout_contact_submission_finish` | guard-sys + token (0321) | systeem/admin-only én eenmalig finish-token van de create-aanroeper (alleen hash in DB); pending <1u, status-allowlist |
| `public.rout_didit_usage_bump` | guard-sys | systeem/admin; callers context-loos gemaakt (provider-callback) |
| `public.rout_didit_usage_release` | guard-sys | systeem/admin; callers context-loos gemaakt |
| `public.rout_lead_capture_insert` | public-bound | alleen profiel met zichtbaar contactformulier, lengte-caps |
| `public.rout_onboarding_draft_drop` | guard-onboarding | token-key gebonden; e-mail-key alleen eigen e-mail/systeem/admin |
| `public.rout_onboarding_draft_put` | guard-onboarding | token-key gebonden; e-mail-key alleen eigen e-mail/systeem/admin |
| `public.rout_poll_vote` | public-bound | voter_key-hash, uniek per poll+voter, optie-range |
| `public.rout_protocol_dpop_spend` | public-bound | jkt+jti uit DPoP-proof, single-use ledger, TTL-cap 5 min |
| `public.rout_purge_expired_ephemeral_vaults` | guard-sys | cron/systeem of admin |
| `public.rout_rate_limit_check_and_increment` | guard-sys (0321) | systeem/admin-only, bucket exact `<naam>:<64 hex>`, venster ≤1 dag; aanroeper context-loos |
| `public.rout_security_event_write` | guard-self | zelf/systeem/admin; p_user null alleen systeem/admin |
| `public.rout_subscriber_sync_result` | guard-owner | eigenaar/systeem/admin (sync context-loos) |
| `public.rout_weather_cache_lease` | guard-sys | systeem/admin; caller context-loos gemaakt |
| `public.rout_weather_cache_store` | guard-sys | systeem/admin; caller context-loos gemaakt |
| `public.rout_webhook_event_claim` | guard-sys | Stripe-webhook/systeem of admin |
| `public.rout_webhook_event_finish` | guard-sys | Stripe-webhook/systeem of admin |
| `public.rout_webhook_event_record` | guard-sys | systeem/admin; callers context-loos gemaakt |
| `public.submit_public_feedback` | public-bound | alleen publiek formulier, rating/comment-validatie in body |
| `vault_enclave.register_server_key` | bootstrap-bound | caller verplicht, alleen als geen actieve key, conflict=noop, audit |

## Stand na 0318

Alle 86 schrijvende definers uit H/I/J/K zijn nu geclassificeerd:
40 nieuw bewaakt (0315–0318), 31 al caller/token-gebonden,
13 publiek-begrensd, 2 bootstrap-once. Resterend uit de inventaris:
klasse G (122 read-only zonder caller-check) — alleen aanpakken waar een
read meer lekt dan publiek bedoeld is; klasse C (19 bewust rout_app-entry)
eerst bedraden of eigen check verifiëren. Bekend restrisico:
context-loze `rout_app`-compromittering (rol-splitsing).

## 0321 — de drie publiek-schrijvende definers

`signin_guard_record` (browser-RPC eruit, systeem/admin-guard, success-clear
server-side na bewezen OPAQUE-login; onbewezen failures worden niet meer
op browser-claim geregistreerd — adaptieve PoW + auth-rate-limit zijn het
kostenmechanisme), `rout_contact_submission_finish` (systeem/admin-guard
plus eenmalig finish-token; de UUID alleen is geen capability meer) en
`rout_rate_limit_check_and_increment` (systeem/admin-guard, strak
bucket-formaat, venster ≤1 dag), met `signin_guard_status`,
`rout_rate_limit_peek` en `rout_contact_submission_create` als directe
buren mee bewaakt. `rout_system` heeft EXECUTE op alle zes; de
`rout_app`-revoke blijft de rol-splitsing-contractstap.

## 0323 — S1 read-only: systeem/geheim/ops

| Functie | Actie | Binding |
|---|---|---|
| `public.contact_submissions_recent_count` | guard-sys | teller per sender-hash; alleen contact-flow/systeem |
| `public.email_freeze_owner` | guard-sys | token-hash + systeem; user-id lekt niet meer aan sessies |
| `public.rout_admin_email_eligible` | guard-sys | admin-e-mail-orakel gesloten |
| `public.rout_admin_permissions_of` | guard-self | zelf/admin/systeem; andermans permissies gesloten |
| `public.rout_admin_trust_mandate_set` | already-admin | rout_recovery_caller_admin in body |
| `public.rout_admin_trust_objection_decide` | already-admin | rout_recovery_caller_admin in body |
| `public.rout_admin_trust_objections` | already-admin | rout_recovery_caller_admin in body |
| `public.rout_alias_jobs_pending` | guard-sys | job-payloads/user-ids alleen cron/systeem |
| `public.rout_alias_queue_summary` | guard-sys | ops-tellers alleen systeem/admin |
| `public.rout_altcha_store_ready` | guard-sys | health-probe alleen systeem/admin |
| `public.rout_any_admin` | guard-sys | bootstrap-check alleen systeem/admin |
| `public.rout_audit_head` | guard-sys | audit-hash/count alleen systeem/admin (anchoring server-side) |
| `public.rout_audit_write_system` | guard-sys | schrijvende systeem-audit; actie-allowlist blijft |
| `public.rout_didit_usage_count` | guard-sys | provider-verbruik alleen systeem/admin |
| `public.rout_due_sunset_accounts` | guard-sys | user-ids + neon_auth_id alleen cron/systeem |
| `public.rout_entitlement_overrides` | guard-sys | overrides van willekeurige scope gesloten; engine context-loos |
| `public.rout_enforce_alias_rename_cooldown` | trigger | trigger-functie, geen RPC-entry |
| `public.rout_mastodon_app_get` | guard-sys | client_secret alleen systeem/admin |
| `public.rout_oauth_client_get` | guard-sys | volledige client-rij (minus secrets) alleen systeem/admin; consent-flow context-loos |
| `public.rout_oauth_client_secret_hash` | guard-sys | secret-hash alleen systeem/admin |
| `public.rout_oauth_client_verified` | public | alleen verified-boolean van publieke client |
| `public.rout_oauth_consent_active` | guard-self | zelf/admin/systeem; consent-status van ander gesloten |
| `public.rout_oauth_signing_keys_list` | guard-sys | private/sealed JWK alleen systeem/admin |
| `public.rout_profile_field_keys` | guard-sys | wrapped field-keys alleen systeem/admin |
| `public.rout_profile_notify_address` | guard-sys | forwarding/e-mail alleen systeem/admin |
| `public.rout_reviewer_admin_id` | guard-sys | admin-user-id alleen systeem/admin |
| `public.rout_subscriber_platform_counts` | guard-sys | platform-tellers alleen systeem/admin |
| `public.rout_telegram_contact_get` | guard-sys | versleuteld telefoonnummer alleen bot/systeem |
| `public.rout_trust_domain_sweep` | guard-sys | domein-nonces alleen cron/systeem |
| `public.rout_weather_cache_read` | guard-sys | cache alleen systeem/admin; caller context-loos |
| `public.rout_webhook_delivery_due` | guard-sys | payloads/urls/secret-ciphertext alleen delivery-cron |

## 0324 — S1 read-only: auth/vault/kaart/anon

| Functie | Actie | Binding |
|---|---|---|
| `vault_enclave.anon_booking_check` | already-caller | anon_caller + nullifier-binding in body |
| `vault_enclave.anon_caller` | already-caller | helper: caller_user_id moet bestaande user zijn |
| `vault_enclave.anon_capacity_open` | already-caller | anon_caller + proof/commitment in body |
| `vault_enclave.anon_host_anchor_public` | public | publieke anchor-key per handle |
| `vault_enclave.anon_host_chain` | public | alleen publieke keys/signatures van de keten |
| `vault_enclave.anon_host_key_init` | already-caller | anon_caller + step-up proof in body |
| `vault_enclave.anon_host_key_retire` | already-caller | anon_caller + eigen key in body |
| `vault_enclave.anon_ledger_append` | revoke-app | interne helper (alleen andere definers); rout_app-EXECUTE ingetrokken |
| `vault_enclave.anon_merge_host` | revoke-app | interne helper via rout_anon_booking_merge; rout_app-EXECUTE ingetrokken |
| `vault_enclave.anon_pseudonym_invalidate` | already-caller | anon_caller-binding in body |
| `vault_enclave.anon_purge_host` | revoke-app | interne helper via rout_anon_booking_purge; rout_app-EXECUTE ingetrokken |
| `vault_enclave.anon_retire_chain` | revoke-app | interne helper; rout_app-EXECUTE ingetrokken |
| `vault_enclave.anon_stepup` | revoke-app | interne helper; proof-consumptie alleen via gebonden definers |
| `public.is_handle_available` | public | beschikbaarheids-boolean, publiek by design |
| `vault_enclave.list_sdm_batches` | already-caller | caller + admin-member, denied-audit in body |
| `vault_enclave.list_sdm_stations` | already-caller | caller + admin-member, denied-audit in body |
| `vault_enclave.member_card_factor` | already-caller | caller-gebonden eigen kaartfactor |
| `vault_enclave.my_passkey_attestations` | already-caller | caller-gebonden eigen attestaties |
| `vault_enclave.pake_login_denied` | guard-sys | schrijvende audit alleen systeem/admin |
| `vault_enclave.pake_registered` | guard-sys | registratie-boolean per auth-user alleen systeem/admin |
| `vault_enclave.pake_registration_for_login` | guard-sys | OPAQUE-record alleen systeem/admin |
| `vault_enclave.pake_setup_active` | guard-sys | setup-envelope alleen systeem/admin |
| `vault_enclave.pending_card_step_up` | already-caller | caller-gebonden eigen step-up |
| `vault_enclave.recovery_v4_material` | already-caller | caller-gebonden eigen sealed materiaal |
| `vault_enclave.recovery_v4_status` | already-caller | caller-gebonden eigen status |
| `public.rout_anon_booking_merge` | already-caller | caller moet secondary zijn |
| `public.rout_anon_booking_purge` | already-token | rout_purge_due-binding in body |
| `public.rout_card_design` | guard-sys | kaartdesign per serial alleen systeem/admin; caller context-loos |
| `public.rout_card_frozen` | guard-sys | freeze-status per serial alleen systeem/admin |
| `public.rout_card_generation` | guard-self | zelf/admin/systeem; generatie van ander gesloten |
| `public.rout_card_status_by_hardware` | guard-sys | kaartstatus per hardware-id alleen systeem/admin |
| `public.rout_card_status_by_serial` | guard-sys | kaartstatus per serial alleen systeem/admin |
| `public.rout_handle_available` | public | beschikbaarheid; eigen handle via current user toegestaan |
| `public.rout_handles_taken` | public | beschikbaarheids-set, publiek by design |
| `public.rout_identity_labels_get` | already-caller | rout_identity_account_visible per account |
| `public.rout_kyc_attest` | already-caller | 6-arg wrapper delegeert naar caller-gebonden 7-arg |
| `public.rout_onboarding_draft_get` | guard-onboarding | token-key gebonden; e-mail-key alleen eigen e-mail/systeem/admin (als put/drop 0318) |
| `public.rout_profile_qa_level` | public | publiek QA-niveau per handle (veiligheidssignaal) |
| `public.rout_public_owner_is_minor` | guard-sys | leeftijdsafgeleide boolean alleen systeem/admin; safety-callers context-loos |
| `public.rout_purge_due` | already-token | purge-context + vervaldatum-helper |
| `public.rout_user_is_minor` | guard-sys | minderjarig-boolean alleen systeem/admin; safety-callers context-loos |
| `vault_enclave.sdm_tap_fleet_keys` | guard-sys | fleet-key envelopes + owner-ids alleen systeem/admin |
| `vault_enclave.server_key_active` | guard-sys | wrapped seed alleen systeem/admin; vault-port context-loos |
| `vault_enclave.server_key_get` | guard-sys | wrapped seed alleen systeem/admin; vault-port context-loos |

## 0325 — S1 read-only: geld/booking/commerce

| Functie | Actie | Binding |
|---|---|---|
| `public.rout_booking_create` | already-delegate | 7-arg wrapper delegeert naar gebonden 9-arg |
| `public.rout_booking_due_calendars` | guard-sys | kalender/user-ids alleen sync-cron |
| `public.rout_booking_event_host_keys` | public | publieke host-keys alleen bij publiek event-type |
| `public.rout_booking_host_free_held` | public | publieke beschikbaarheids-boolean |
| `public.rout_booking_ledger_entries` | already-caller | rout_booking_ledger_caller in body |
| `public.rout_booking_profile_host_key` | public | publieke host-key alleen bij zichtbaar booking-blok |
| `public.rout_booking_public_constraints` | public | publieke booking-constraints |
| `public.rout_booking_public_days` | public | publieke booking-dagen |
| `public.rout_booking_public_event_type` | public | publiek event-type |
| `public.rout_booking_public_sessions` | public | publieke sessies |
| `public.rout_booking_public_type_for_handle` | public | publiek event-type per handle |
| `public.rout_booking_stale_hosts` | guard-sys | stale host-ids alleen systeem/admin |
| `public.rout_poll_tally` | public | publieke poll-telling |
| `public.rout_pricing_get` | public | publieke pricing |
| `public.rout_psp_public_providers` | public | publieke PSP-providers per user |
| `public.rout_psp_tip_credential` | guard-sys | tip-credential ciphertext alleen systeem/admin |
| `public.rout_public_didit_member_count` | public | publieke geaggregeerde teller |
| `public.rout_public_treasury_ledger` | public | publieke treasury-transparantie |
| `public.rout_public_treasury_siblings` | public | publieke treasury-transparantie |
| `public.rout_public_treasury_summary` | public | publieke treasury-transparantie |
| `public.rout_public_ws_support` | public | IBAN alleen als support publiek aanstaat + KYC-naamcheck (bewust publiek) |
| `public.rout_referral_counts` | guard-self | zelf/admin/systeem; counts van ander gesloten |
| `public.rout_support_pending` | guard-sys | pending donatie per OGM/ref alleen systeem/admin |
| `public.rout_vp_find` | guard-sys | verificatiebetaling alleen systeem/admin |
| `public.rout_vp_get` | guard-sys | verificatiebetaling alleen systeem/admin |
| `public.rout_vp_paid_sequence` | guard-sys | betaalsequentie alleen systeem/admin |
| `public.rout_vp_request_for_wallet` | guard-sys | wallet-request alleen systeem/admin |
| `public.rout_vp_sepa_candidates` | guard-sys | SEPA-kandidaten alleen systeem/admin |
| `public.rout_workspace_owner_pro_for_life` | guard-sys | entitlement-boolean alleen systeem/admin; caller context-loos |
| `public.rout_ws_psp_tip_credential` | guard-sys | tip-credential ciphertext alleen systeem/admin |
| `public.rout_ws_support_norm` | already-caller | immutable normalisatie-helper zonder rout_app-EXECUTE (alleen intern) |
| `public.workspace_may_drop_suffix` | already-caller | alleen trigger-helpers (enforce_workspace_*) roepen aan in member-context; guard zou slug-flow breken, boolean is laag-sensitief |

## 0326 — S1 read-only: publiek profiel/workspace/social

| Functie | Actie | Binding |
|---|---|---|
| `public.enforce_short_link_limits` | trigger | trigger-functie, geen RPC-entry |
| `public.get_public_profile` | fix-public | prive/banned/suspended profiel geeft geen rij meer (zelf/admin uitgezonderd); e-mail alleen als show_email_publicly |
| `public.public_app_credentials` | public | alleen publieke credentials + publicProfile/banned/suspended-checks in body |
| `public.read_public_events` | public | publieke events |
| `public.read_public_fediverse` | public | publieke fediverse-data |
| `public.read_public_feedback` | public | publieke feedback |
| `public.resolve_short_link` | fix-public | target_url alleen bij status ok; disabled/expired lekt geen doel meer |
| `public.rout_migrated_workspace_for_handle` | public | publieke migratie-redirect per handle |
| `public.rout_presence_public` | public | publieke presence |
| `public.rout_protocol_head` | public | publieke protocol-transparantie |
| `public.rout_protocol_read` | public | publieke protocol-transparantie |
| `public.rout_protocol_revoked` | public | publieke protocol-transparantie |
| `public.rout_public_avatar` | public | publieke avatar |
| `public.rout_public_calendar` | public | publieke kalender per public-id |
| `public.rout_public_identity_badges` | public | publieke badges |
| `public.rout_public_identity_tiers` | public | publieke tiers alleen bij verified profiel |
| `public.rout_public_partner_attestations` | public | publieke partner-attestaties |
| `public.rout_public_social_links` | public | publieke social links |
| `public.rout_public_status_active` | public | publieke status-boolean |
| `public.rout_public_supporter_presentation` | public | publieke supporter-presentatie |
| `public.rout_public_workspace` | public | publieke workspace |
| `public.rout_public_workspace_relme` | public | publieke rel=me |
| `public.rout_public_workspace_relme_verified` | public | publieke rel=me-verificatie |
| `public.rout_public_workspace_trust` | public | publieke workspace-trust |
| `public.rout_public_ws_ask_key` | public | publieke ask-key |
| `public.rout_public_ws_faq` | public | publieke FAQ |
| `public.rout_qa_public` | public | publieke QA |
| `public.rout_workspace_atproto_did` | public | publieke DID per slug/domein |
| `public.rout_workspace_slug_for_domain` | public | publieke slug-resolutie per domein |
| `public.rout_workspace_slug_taken` | public | beschikbaarheids-boolean |
| `public.rout_workspace_team` | already-caller | workspace owner/admin via rout_workspace_role; e-mails alleen voor hen |
| `public.workspace_slug_for_root_alias` | public | publieke slug-resolutie per alias |
