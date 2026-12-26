# Attack-surface pruning — Batch 2/3, OpenStack window, live-proof verdicts

Status: **evidence + click route, 2026-12-24. No live mutation, no
revocation, no secret values.** Companion to
`ADR-12-ZERO-TRUST-ROTATION.md` and `TAINT-LEDGER.md` (T-06/T-10).
Rule throughout: a credential that is not provably used by live
code is **scrap** (revoke/remove), not rotated into a fresh copy of
itself. Rotation preserves attack surface; pruning deletes it.

## 0. Verdicts first (explicit, from evidence)

| Gate | Verdict | Evidence |
|---|---|---|
| #287 wallet dual-verify **live** | **FAIL — proof gate, not code** | Merged `20db9efc`, live as gen50 (`secrets: null`, V2 not provisioned), CI 21/21 incl. "v1 passes keep verifying after v2 configured", live `GET /api/wallet/key` = 401 unauthenticated before/after. Missing: a pre-gen50 v1 pass verifying live via `/api/access/verify`, live issuance still minting `key_` (not `key2_`) serials, and console `activate_ok` for gen50–53 (token expired). Until those three are shown, "live" is unproven. |
| Magic-link **redeem** on current Brevo key | **FAIL — not performed** | Brevo delivery proven 2026-12-23 22:56 CET; redeem never completed. The 2026-12-24 attempt to `hallo@rout.be` correctly sent nothing (`disableSignUp: true`, no account = silent no-send), so it proves the gate, not redeem. Scanner-GET burn is real on main (Better Auth consumes atomically on GET); fix is Draft PR #322 (GET renders confirm, POST redeems), not merged/deployed. Brevo injects `List-Unsubscribe` + click-tracking (`r.click.rout.be`) — redeem URL purity must be checked in the real mailbox before claiming PASS. |
| Gen53 applied + 17 timers | **FAIL — console proof missing** | Desired-state gen53 on main (`8d86791d`), health 0337 operational both hosts IPv4+IPv6, CI Boot e2e green. Last console proof is gen49; applied-generation/timers for gen50–53 are unproven since the Keystone token expired (~15:59 CET). §1 is the unblock. |

FAIL here means "do not claim it", not "it is broken". Each FAIL
names the exact proof that flips it; none flips by extrapolation.

## 1. OpenStack restricted application credential — 48h, lowest role, exact click route

Purpose, bounded: Nova console-output proof (gen50–53) + Swift
secret delivery for Batch 2/3 (container/object PUT, verify,
Temp-URL-Key, delete). Nothing else. Taint entry **T-10** is
pre-written in the ledger before creation.

Why these roles and no fewer: `reader` alone cannot POST the
console action or write Swift; `member` is the Nova owner role
for `os-getConsoleOutput`; `SwiftOperator` is the Swift write
role; in region `dc4-a` `member` does **not** imply `reader`
(Infomaniak policy docs), so reader is listed explicitly. Roles
are the ceiling — the access rules below are the actual boundary.
No `load-balancer_member`, no `creator`, Unrestricted **off**
(an unrestricted credential can mint further credentials:
persistence, refused).

Click route (operator, Horizon on pub2, rout project selected —
wrong project scope = 401/404, check the project switcher first):

1. Log in to Horizon (`api.pub2.infomaniak.cloud`), select the
   rout Public Cloud project, region `dc4-a`.
2. **Identity → Application Credentials → Create Application
   Credential**.
3. Name: `rout-batch23-48h-20261224`. Description:
   `Batch2/3 secret delivery + gen50-53 console proof; T-10; delete after use`.
4. Secret field: leave empty — generated, never typed or chosen.
5. Expiration: exactly creation time **+48h** (set the picker to
   that date/time; if created 2026-12-24 ~20:30 CET, expiry is
   2026-12-26 ~20:30 CET — compute at click time, do not copy a
   stale date). No "never expires".
6. Roles: tick **`member`**, **`reader`**, **`SwiftOperator`**
   only. Untick everything else, including any pre-ticked role.
7. **Unrestricted: leave OFF.**
8. Access rules: paste the JSON below, substituting the real
   project/server IDs from the existing operator scripts (IDs are
   deliberately not printed in this public doc). Paths carry no
   service prefix (`/compute`, `/object` are stripped), per
   Infomaniak access-rule docs.
9. **Create Application Credential.** The secret is shown once:
   download the openrc/YAML into the password manager only.
   Never paste it in chat, mail or Git.
10. Report back names only: credential name + ID, expiry shown,
    roles shown. Then the delivery-route decision below.

```json
[
  {"service": "compute", "method": "POST",
   "path": "/v2.1/<project-id>/servers/<v9-server-id>/action"},
  {"service": "object-store", "method": "PUT",
   "path": "/v1/AUTH_<project-id>/rout-secrets-**"},
  {"service": "object-store", "method": "HEAD",
   "path": "/v1/AUTH_<project-id>/rout-secrets-**"},
  {"service": "object-store", "method": "GET",
   "path": "/v1/AUTH_<project-id>/rout-secrets-**"},
  {"service": "object-store", "method": "DELETE",
   "path": "/v1/AUTH_<project-id>/rout-secrets-**"},
  {"service": "object-store", "method": "POST",
   "path": "/v1/AUTH_<project-id>"}
]
```

Known sharp edge: the last rule (account POST, sets
`X-Account-Meta-Temp-URL-Key`) is account-wide by Swift design —
rotating it invalidates every outstanding TempURL. It is in
scope only inside a scheduled install window, and the container
+ object are deleted in the same window.

**Delivery blocker, stated plainly:** creating this credential
does not by itself give the agent a usable login. Keystone wants
the secret in the JSON body of `POST /identity/v3/auth/tokens`;
the vault injects header/query/path only (401 verified earlier).
Two honest routes, operator picks one: (a) mint a short-lived
token outside agent context and deliver only that token via
secure card (`custom_header:X-Auth-Token`, hosts
`api.pub2` + `s3.pub2`), or (b) first prove a body-injection path
with a throwaway credential. A secret-only card without (a) or
(b) is a FAIL, recorded as such in T-10 close-out.

Close-out (same window, not "later"): console proof captured,
Swift container/object deleted + HEAD 404, credential deleted in
Horizon (expiry alone is not deletion), negative test refused,
T-10 closed with delivery route and class.

## 2. Batch 2/3 — active vs scrap, additive vs instant-kill

Classes: **ADDITIVE** = new beside old, deploy → prove → revoke,
rollback = previous generation. **INSTANT-KILL** = the rotate
action kills the old value; pre-staged generation + back-to-back
deploy + standby, daluren, last in batch. **UNPROVEN → treat as
INSTANT.** **SCRAP** = no live code path; revoke/remove, do not
rotate. Every row is tainted (`provider_residence`, T-06) until
revoke is proven with a negative test.

### Batch 2 — identity/OAuth + Neon

| Credential | Active or scrap | Class | Note |
|---|---|---|---|
| `GOOGLE_CLIENT_SECRET` | Active sign-in | ADDITIVE | Add Secret, two valid; disable old after sign-in proof |
| `GITHUB_CLIENT_SECRET` | Active sign-in (OAuth App, not App install) | ADDITIVE | Generate new, delete old after deploy |
| `GITLAB_CLIENT_SECRET` | Active sign-in | INSTANT-KILL (renew) | Prefer second GitLab application (new client_id) to convert to additive |
| `APPLE_CLIENT_SECRET` | Configured, **no UI button** — prove reachability or scrap | ADDITIVE (JWT re-mint) / INSTANT (.p8 revoke) | Re-mint does not untaint a leaked .p8; new .p8 + deploy + revoke old does. Verify .p8 custody + 6-month expiry calendar |
| `INFOMANIAK_CLIENT_SECRET` | Active sign-in (generic OAuth) | UNPROVEN → INSTANT | Second OAuth application converts to additive |
| `SNAPCHAT_CLIENT_SECRET` | Active linking only, **not sign-in** | UNPROVEN → INSTANT | State HMAC burns in-flight states (10 min), harmless |
| `SPOTIFY_CLIENT_SECRET` | Active presence only, **not sign-in** | INSTANT-KILL | Refresh tokens survive, work again after deploy |
| `LASTFM_API_KEY` | Active presence card | ADDITIVE, Pro gate | Since 2026-12-01 read methods need Last.fm Pro on key owner — verify before creating replacement |
| `SOVEREIGN_AI_API_KEY` | Active (Infomaniak AI) | ADDITIVE | New token scoped to AI Tools only |
| `IMPROVMX_API_KEY` | **Scrap candidate** — MX is Infomaniak-only; code default is the only thing keeping it alive (T-07) | UNPROVEN → INSTANT if rotated | Code first (explicit opt-in, PR #313), then remove key / close account. Do not rotate a dead provider into permanence |
| `DATABASE_URL` (Neon) | Active | ADDITIVE (new role) / INSTANT (password reset — refused) | New login role via SQL (console roles get `neon_superuser`), membership only, canary before overlay |

### Batch 3 — payment/SMS/messaging

| Credential | Active or scrap | Class | Note |
|---|---|---|---|
| `STRIPE_SECRET_KEY` | Active | ADDITIVE | New restricted key, exact 5 permissions in §3; never roll with expiry=Now |
| `STRIPE_WEBHOOK_SECRET` | Active | ADDITIVE, timed overlap | Roll with delayed expiry, deploy well inside window (plan ≤24h); delete any leftover `vercel.app` endpoint first |
| `DIDIT_API_KEY` | Active KYC | ADDITIVE (verify in console) | Confirm create does not replace |
| `DIDIT_WEBHOOK_SECRET` | Active | ADDITIVE, 24h overlap | `-Previous` header accepted by code; confirm destination is not legacy `webhook_url` |
| `BUNQ_API_KEY` | Active banking | ADDITIVE + re-registration | Waking hours; installation/device binding per key |
| `BUNQ_OAUTH_CLIENT_SECRET` | Active member-linking | UNPROVEN → INSTANT | One OAuth client at a time; `BUNQ_PRIVATE_KEY` is never-blind, untouched here |
| `BANKING_WEBHOOK_SECRET` | Verify sender still exists, else scrap | Coordinated flip | No dual-accept in code: dual-accept Draft first, or flip with sender + retry |
| `TELEGRAM_BOT_TOKEN` | Verify bot still used, else scrap | INSTANT-KILL, no rollback | BotFather `/revoke` last, standby, `setWebhook` immediately after |
| `SMS_API_KEY` | **Scrap unless** `SMS_PROVIDER=twilio\|brevo` on v9 (names-only check decides) | ADDITIVE if Twilio | Default provider is android-gateway; rotating a moot key is surface preserved |
| `SMS_GATEWAY_PASSWORD` | Active if android-gateway (default) | INSTANT-KILL | Phone in hand, re-auth all devices, OTP test after |
| `KCHAT_WEBHOOK_URL` | Active contact form | ADDITIVE | URL is the credential; new webhook → form test → delete old |
| Old `BREVO_API_KEY` + old Scaleway pair | Bridging replacements live since gen42 | Revoke-only, gated | Only after custody proof + Scaleway write/read/delete proof + magic-link redeem PASS (§0) |
| `SMTP_PASS_AUTH/SYSTEM` | Residue in rout-admin (T-09) | Remove, not rotate | Relay replaces it; no devices on `hallo@rout.be`, quota stays 1/1 |

### Batch 3R — scrap, revoke-only (no generation, no rotation)

Secret-shaped names with no live code path — revoke at provider
if still valid, drop the name, grep-gate: `BUNQ_CLIENT_SECRET`,
`DISCORD_CLIENT_SECRET`, `GOOGLE_PRIVATE_KEY` (delete GCP
service-account key), `META_CLIENT_SECRET`, `NEON_API_KEY`,
`OAUTH_STATE_SECRET`, `ROUT_PROVIDER_SIGNIN_KEY`,
`ROUT_VAULT_KEY`, `S3_ACCESS_KEY`/`S3_SECRET_KEY` (T-05),
`SEND_EMAIL_HOOK_SECRET`, `STEAM_API_KEY`, `TWITCH_CLIENT_SECRET`,
`WAKATIME_CLIENT_SECRET`. Evidence-backed remove-only:
`ROUT_API_KEY`, `ROUT_CLIENT_SECRET` (check `oauth_clients` table
first). Provider-side residue: supabase/resend integrations,
Vercel GitHub App installation (operator click, unverified),
`custom.vercel` token at teardown. Each scrap item closes only
with provider-side proof (key gone/refused), not with a grep.

Not in Batch 2/3, still tainted, own tracks: dual-verify
generate-new set, never-blind kid v1→v2 set, relogin set,
config/config-remove names. Pruning them follows the same rule:
prove use or delete, never rotate by reflex.

## 3. Stripe restricted key — exact 5 permissions

Platform key only (creator/workspace `rk_` keys sealed in DB are
unchanged; code already demands PaymentIntents-Write-only there).
Write implies Read. **Everything not listed: None.**

| # | Resource | Level | Code proof |
|---|---|---|---|
| 1 | Checkout Sessions | **Write** | 6× `POST /v1/checkout/sessions` (payment + subscription mode, inline `price_data`) + retrieve with expand |
| 2 | PaymentIntents | **Write** | create + update + retrieve (`verification.server.ts`) |
| 3 | Customers | **Write** | metadata update only (`workspace-conversion.server.ts`); Write is the lowest level covering POST |
| 4 | Charges and Refunds | **Read** | `GET /v1/charges/{id}` + `latest_charge` expand; no refund creation anywhere |
| 5 | Accounts | **Read** | Solely the `GET /v1/account` health probe; drop to None once the probe moves to `GET /v1/payment_intents?limit=1` (own Draft) |

Explicitly None, with reason: Products/Prices (inline price
data), Subscriptions/Invoices (Checkout creates, webhooks
maintain, no API call), Payment Methods/SetupIntents (Elements
client-side), Refunds-Write/Disputes (webhook receipt only),
Connect accounts/links/transfers/payouts (no call, no
`Stripe-Account` header), Balance/Events/Files/Coupons/Tax/
Billing Portal/Webhook Endpoints/Terminal/Radar/Issuing (no
call). Publishable key unchanged (public by design).

Gate before live swap: sandbox `rk_test` with exactly these 5,
five flows green — checkout payment + subscription (SEPA + card),
PaymentIntent create-with-customer + Elements confirm + update +
retrieve, payer-name expand, customer metadata update, health
probe. A 403 names the missing permission; add only that, never
preventively. Then live key → deploy → payment test → expire old
key → negative test.

## 4. Sequencing that keeps the surface shrinking

1. Names-only checks first (one read decides several rows):
   `SMS_PROVIDER` class + `SMS_GATEWAY_*`/`SMS_SENDER_ID`
   presence, Apple reachability, Telegram/banking-webhook
   liveness, Stripe endpoint list, Didit destination type,
   Last.fm Pro, ImprovMX multi-key possibility.
2. Scrap (3R) before rotation: every revoked dead key is surface
   that cannot leak during the batches.
3. Additive rows in normal generations, canary before promote
   (ADR-12 §2), revoke + negative test after verify.
4. Instant-kill rows pre-staged, back-to-back, daluren/standby,
   Telegram and sms-gate last with hard standby.
5. §0 FAILs flip only on their named proofs; old Brevo/Scaleway
   revoke waits for all three.
