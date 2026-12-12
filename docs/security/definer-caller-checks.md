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
