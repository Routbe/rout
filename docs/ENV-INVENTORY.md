# Environment inventory (PR A, Phase 5)

Names only. No secret values were read into, printed in, or committed by this
inventory. Machine-readable source: `docs/env-inventory.json`.
Guard: `bun run env:check` fails when code reads an env var that is not
classified here. It runs in CI as a step of the required `Type check` job
(no new check name, so branch protection is unchanged) and needs no
installed dependencies.

`PROMO_CODES` is `optional-secret`, not config: its JSON value holds
redeemable promo codes (server-only fallback in `src/lib/promo.server.ts`;
the database table is the primary store). Never copy it to staging as
config — leave it unset there or issue staging-only codes, and generate
fresh codes at cutover (`generate-new-at-cutover`).

`GO_LINK_SECRET_PREVIOUS` is verify-only for untagged legacy `/go` links
and referral invite proofs after `GO_LINK_SECRET` rotates: signing uses
`GO_LINK_SECRET` alone (version-tagged `v2.`, no session/auth/database
fallback), legacy verification ends at the explicit sunset
`2027-12-23T00:00:00Z`, and the previous secret is removed then
(`remove-at-legacy-sunset`).

Booking secrets are purpose-bound: `BOOKING_SIGNING_SECRET` (or the older
dedicated alias `BOOKING_TOKEN_SECRET` when the canonical name is unset)
signs booking accept/decline links as v3 tokens, with no fallback to
`BETTER_AUTH_SECRET`; legacy pre-v3 links verify against the dedicated
secrets or `BETTER_AUTH_SECRET` only until their own expiry.
`BOOKING_HMAC_KEY` (at least 32 characters) hashes external calendar
event ids into busy blocks (hash v2); calendar sync fails closed without
it and never falls back to `CONTACT_HASH_SALT`.
`BOOKING_HMAC_KEY_PREVIOUS` is the verify-only dual-secret overlap slot
for rotating it: new busy blocks hash only under `BOOKING_HMAC_KEY`,
provider ids minted under the previous key keep verifying until every
calendar has re-synced, and the slot is removed then
(`remove-at-legacy-sunset`). Both stay
`optional-secret` here because they are required only when those booking
features run, not for every deploy (for example not in admin mode).

Audit signing migration (2026-12-23): `ROUT_AUDIT_SIGNING_PRIVATE_KEY`
(Ed25519) is the only checkpoint signer once configured;
`ROUT_AUDIT_REQUIRE_ED25519=1` refuses legacy HMAC signing so
`ROUT_AUDIT_SIGNING_SECRET` can leave the app environment. Its value
survives only as `ROUT_AUDIT_HMAC_VERIFY_SECRET` in operator verify-only
custody (never on the app server, never blind-rotated: old checkpoints
must stay verifiable), with `ROUT_AUDIT_PINNED_PUBLIC_KEYS` pinning the
Ed25519 public keys for `scripts/audit-checkpoint-verify.ts`.
`ROUT_AUDIT_UA_SALT` salts audit user-agent hashes separately from every
signing key. Names only, as everywhere in this inventory.

`IMPROVMX_API_KEY` is `dead-remove`: the alias provider it belonged to
is purged from code (only the own 6A sidecar can be selected, unset
means aliases stay `pending`), so the name survives only in a negative
test and in the live bundle until the dlp.li mail gate clears and the
name is dropped from the bundle and revoked at the provider. The
regression gate `scripts/check-no-improvmx.ts` keeps it from returning.

## Counts (verified 2026-12-12, read-only)

- Vercel project `rout`: 163 entries, 147 unique names, duplicates per target below.
- Vercel project `admin` (rout.dlp.li, repo Routbe/rout-172): 28 entries.
- Code (`src/`, `worker/`, `scripts/`): 178 distinct env names read.
- `ENVIRONMENT.md` documents about 114 variables; the real union is
  268 names once aliases, worker, scripts, test-only and Vercel-only
  names are counted. The 114 figure understates the surface.
- Neon project ROUT: PostgreSQL 18, roles rout_app, rout_omni_worker,
  sandbox_exec, rout_merge_executor, neondb_owner; no rout_migrator yet;
  logical replication off. `DATABASE_URL`/`OMNI_DATABASE_URL`/`MIGRATION_URL`
  are therefore recreated against Infomaniak PostgreSQL roles, never copied.

## Classes

- **alias-deprecated** (48): `APPLE_ID`, `APPLE_OAUTH_CLIENT_ID`, `APPLE_OAUTH_CLIENT_SECRET`, `APPLE_PASS_CERTIFICATE`, `APPLE_PASS_KEY`, `APPLE_PASS_KEY_PASSPHRASE`, `APPLE_PASS_TYPE_ID`, `APPLE_SECRET`, `APPLE_TEAM_ID`, `APPLE_WWDR_CERTIFICATE`, `APP_URL`, `AUTH_APPLE_ID`, `AUTH_APPLE_SECRET`, `AUTH_GITHUB_ID`, `AUTH_GITHUB_SECRET`, `AUTH_GITLAB_ID`, `AUTH_GITLAB_SECRET`, `AUTH_GOOGLE_ID`, `AUTH_GOOGLE_SECRET`, `AUTH_SECRET`, `GITHUB_ID`, `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET`, `GITHUB_SECRET`, `GITLAB_ID`, `GITLAB_OAUTH_CLIENT_ID`, `GITLAB_OAUTH_CLIENT_SECRET`, `GITLAB_SECRET`, `GOOGLE_ID`, `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET`, `GOOGLE_PRIVATE_KEY`, `GOOGLE_SECRET`, `GOOGLE_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_WALLET_CLASS_ID`, `GOOGLE_WALLET_SERVICE_ACCOUNT`, `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY`, `S3_ACCESS_KEY`, `S3_BUCKET`, `S3_CLIENT_BUCKET`, `S3_ENDPOINT`, `S3_INTERNAL_BUCKET`, `S3_SECRET_KEY`, `SCALEWAY_BUCKET`, `STEAM_API_KEY`, `VITE_APP_URL`, `VITE_NEXT_PUBLIC_APP_URL`, `VITE_STRIPE_PUBLISHABLE_KEY`
- **dead-remove** (21): `BUNQ_CLIENT_ID`, `BUNQ_CLIENT_SECRET`, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `EMAIL_FROM`, `IMPROVMX_API_KEY`, `FALLBACK_MAIL_API_KEY`, `FALLBACK_MAIL_API_URL`, `LOVABLE_API_KEY`, `META_CLIENT_ID`, `META_CLIENT_SECRET`, `NEON_API_KEY`, `OAUTH_STATE_SECRET`, `ROUT_PROVIDER_SIGNIN_KEY`, `ROUT_VAULT_KEY`, `SEND_EMAIL_HOOK_SECRET`, `TRAKT_CLIENT_ID`, `TWITCH_CLIENT_ID`, `TWITCH_CLIENT_SECRET`, `WAKATIME_CLIENT_ID`, `WAKATIME_CLIENT_SECRET`
- **migration-only-secret** (1): `MIGRATION_URL`
- **optional-config** (76): `APPLE_APP_BUNDLE_IDENTIFIER`, `APPLE_CLIENT_ID`, `APPLE_WALLET_CERT_PEM`, `APPLE_WALLET_KEY_PEM`, `APPLE_WALLET_TEAM_ID`, `APPLE_WALLET_WWDR_PEM`, `APP_MODE`, `BLUESKY_ALLOWED_AUTH_SERVERS`, `BREVO_ADMIN_EMAIL`, `BREVO_REPLY_TO_EMAIL`, `BREVO_SENDER_EMAIL`, `BREVO_SENDER_NAME`, `BREVO_SMS_SENDER`, `BUNQ_ENV`, `BUNQ_OAUTH_CLIENT_ID`, `CODE_SCHEMA_LEVEL`, `CONTACT_ADMIN_EMAIL`, `DATABASE_POOL_MAX`, `DATABASE_TLS_CA_PEM`, `DATABASE_TLS_CERT_PEM`, `DATABASE_TLS_SERVERNAME`, `DIDIT_WORKFLOW_ID`, `ERROR_REPORT_EMAIL`, `GITHUB_CLIENT_ID`, `GITLAB_CLIENT_ID`, `GITLAB_ISSUER`, `GITLAB_REDIRECT_URI`, `GOOGLE_CLIENT_ID`, `GOOGLE_WALLET_ISSUER_ID`, `GOOGLE_WALLET_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_WALLET_SMART_TAP_ISSUER_ID`, `HOST`, `INFOMANIAK_AI_PRODUCT_ID`, `INFOMANIAK_CLIENT_ID`, `KCHAT_USERNAME`, `MAIL_PROVIDER`, `OIDC_CLIENT_ID`, `OIDC_DISCOVERY_URL`, `PORT`, `PROTON_CLIENT_ID`, `PROTON_DISCOVERY_URL`, `ROUT_AGENT_PROVIDER_EGRESS_CIDRS`, `ROUT_AUDIT_ANCHOR_URL`, `ROUT_AUDIT_PINNED_PUBLIC_KEYS`, `ROUT_AUDIT_REQUIRE_ED25519`, `ROUT_CLIENT_ID`, `ROUT_DB_ROLE_SPLIT`, `ROUT_FORWARD_EMAIL_DOMAIN`, `ROUT_HSTS_PRELOAD`, `ROUT_REDIRECT_URI`, `S3_BUCKET_NAME`, `S3_REGION`, `SCALEWAY_CLIENT_BUCKET`, `SCALEWAY_DEFAULT_BUCKET`, `SCALEWAY_ENDPOINT`, `SCALEWAY_INTERNAL_BUCKET`, `SCALEWAY_REGION`, `SELFHOST_ENABLED`, `SMS_ALLOW_INTERNATIONAL`, `SMS_GATEWAY_DEVICE_ID`, `SMS_GATEWAY_URL`, `SMS_GATEWAY_USER`, `SMS_PROVIDER`, `SMS_SENDER_ID`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER_AUTH`, `SMTP_USER_SYSTEM`, `SNAPCHAT_CLIENT_ID`, `SOVEREIGN_AI_BASE_URL`, `SOVEREIGN_AI_FALLBACK_MODEL`, `SOVEREIGN_AI_MODEL`, `SPOTIFY_CLIENT_ID`, `WALLET_ASSET_ORIGIN`, `W_IDENTITY_CLIENT_ID`, `W_IDENTITY_ISSUER`
- **optional-secret** (77): `ADMIN_BOOTSTRAP_TOKEN`, `APPLE_CLIENT_SECRET`, `APPLE_WALLET_KEY_PASSPHRASE`, `APPLE_WALLET_PASS_TYPE_ID`, `BANKING_WEBHOOK_HMAC_SECRET`, `BANKING_WEBHOOK_SECRET`, `BANKING_WEBHOOK_SECRET_PREVIOUS`, `BOOKING_HMAC_KEY`, `BOOKING_HMAC_KEY_PREVIOUS`, `BOOKING_SIGNING_SECRET`, `BOOKING_TOKEN_SECRET`, `BREVO_API_KEY`, `BUNQ_API_KEY`, `BUNQ_OAUTH_CLIENT_SECRET`, `BUNQ_PRIVATE_KEY`, `CARD_LIVENESS_SECRET`, `CONTACT_HASH_SALT`, `DATABASE_TLS_KEY_PEM`, `DIDIT_API_KEY`, `DIDIT_WEBHOOK_SECRET`, `EMAIL_INBOUND_TOKEN`, `GITHUB_CLIENT_SECRET`, `GITHUB_PUBLIC_TOKEN`, `GITHUB_TOKEN`, `GITLAB_CLIENT_SECRET`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_WALLET_PRIVATE_KEY`, `GO_LINK_SECRET`, `GO_LINK_SECRET_PREVIOUS`, `INFOMANIAK_CLIENT_SECRET`, `KCHAT_WEBHOOK_URL`, `LASTFM_API_KEY`, `MASTODON_STATE_SECRET`, `OAUTH_CLIENT_SECRET_PEPPER`, `OIDC_CLIENT_SECRET`, `PEPPER_SECRET`, `PHONE_ENCRYPTION_KEY`, `POW_SECRET`, `PROMO_CODES`, `PROTON_CLIENT_SECRET`, `PUBLIC_REF_SECRET`, `PUBLIC_REF_SECRET_V2`, `QA_HMAC_SECRET`, `REVIEW_LINK_SECRET`, `ROUT_API_KEY`, `ROUT_AUDIT_ANCHOR_TOKEN`, `ROUT_AUDIT_HMAC_VERIFY_SECRET`, `ROUT_AUDIT_SIGNING_PRIVATE_KEY`, `ROUT_AUDIT_SIGNING_SECRET`, `ROUT_AUDIT_UA_SALT`, `ROUT_CLIENT_SECRET`, `ROUT_EVIDENCE_KEK`, `ROUT_EVIDENCE_KEK_PREVIOUS`, `ROUT_PROVIDER_SIGNING_KEK`, `ROUT_SYBIL_PEPPER`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `SCALEWAY_ACCESS_KEY`, `SCALEWAY_SECRET_KEY`, `SESSION_SECRET`, `SMS_API_KEY`, `SMS_GATEWAY_PASSWORD`, `SMS_INBOUND_TOKEN`, `SMTP_PASS_AUTH`, `SMTP_PASS_SYSTEM`, `SNAPCHAT_CLIENT_SECRET`, `SOVEREIGN_AI_API_KEY`, `SPOTIFY_CLIENT_SECRET`, `STEAM_WEB_API_KEY`, `STRIPE_SECRET_KEY`, `STRIPE_SUPPORT_WEBHOOK_SECRET`, `STRIPE_WEBHOOK_SECRET`, `SUBSCRIBER_ENCRYPTION_KEY`, `TELEGRAM_BOT_TOKEN`, `WALLET_ID_SECRET`, `WALLET_ID_SECRET_V2`, `W_IDENTITY_CLIENT_SECRET`
- **platform-never-carry** (7): `DEV`, `MODE`, `NITRO_PRESET`, `NODE_ENV`, `PROD`, `VERCEL`, `VERCEL_ENV`
- **public-config** (22): `APPLE_WALLET_NFC_PUBLIC_KEY`, `BETTER_AUTH_URL`, `BUNQ_PUBLIC_KEY`, `BUNQ_SERVER_PUBLIC_KEY`, `INDEXNOW_KEY`, `NEXT_PUBLIC_APP_URL`, `PAYMENT_BENEFICIARY`, `PIX_CITY`, `PIX_KEY`, `PUBLIC_ORIGIN`, `PUBLIC_SITE_URL`, `ROUT_BILLING_EMAIL`, `ROUT_COMPANY_ADDRESS`, `ROUT_COMPANY_NAME`, `ROUT_TREASURY_BIC`, `ROUT_TREASURY_IBAN`, `ROUT_TREASURY_NAME`, `ROUT_VAT_NUMBER`, `STRIPE_PUBLISHABLE_KEY`, `UPI_VPA`, `VITE_APP_MODE`, `VITE_PUBLIC_SITE_URL`
- **required-config** (2): `ADMIN_EMAIL`, `OWNER_EMAILS`
- **required-secret** (12): `ALTCHA_HMAC_KEY`, `APP_SESSION_SECRET`, `BETTER_AUTH_SECRET`, `CRON_SECRET`, `DATABASE_URL`, `IDENTITY_HASH_PEPPER`, `NEON_AUTH_COOKIE_SECRET`, `PSP_ENCRYPTION_KEY`, `ROUT_PROVIDER_PAIRWISE_SECRET`, `ROUT_RECOVERY_FACTOR_SECRET`, `ROUT_SUBJECT_MASTER_KEY`, `ROUT_VAULT_KEK`
- **test-only** (10): `CLEANUP_ORIGIN`, `DUDECT_CHUNK`, `DUDECT_N`, `DUDECT_ONLY`, `DUDECT_PROGRESS`, `DUDECT_REPORT`, `DUDECT_WARMUP`, `OMNI_DISPOSABLE_TEST_URL`, `ROUT_E2E_ORIGIN`, `ROUT_ZK_DEV_WASM`
- **worker-config** (4): `CHROMIUM_PATH`, `OMNI_APP_ORIGIN`, `OMNI_EVENTS_URL`, `OMNI_RENDER_HOSTS`
- **worker-secret** (2): `OMNI_DATABASE_URL`, `OMNI_REALTIME_SECRET`

## Duplicates per Vercel target (rout project)

- `ADMIN_EMAIL`: 3 entries, targets [['production'], ['preview'], ['development']]
- `APP_URL`: 3 entries, targets [['production'], ['preview'], ['development']]
- `BANKING_WEBHOOK_SECRET`: 3 entries, targets [['preview'], ['production'], ['development']]
- `BUNQ_CLIENT_ID`: 3 entries, targets [['production'], ['development'], ['preview']]
- `BUNQ_CLIENT_SECRET`: 3 entries, targets [['production'], ['development'], ['preview']]
- `BUNQ_OAUTH_CLIENT_ID`: 3 entries, targets [['production'], ['preview'], ['development']]
- `BUNQ_OAUTH_CLIENT_SECRET`: 3 entries, targets [['production'], ['development'], ['preview']]
- `BUNQ_PUBLIC_KEY`: 3 entries, targets [['production'], ['preview'], ['development']]

Per-target duplicates must collapse to one classified value per environment
(staging/production) in SOPS; divergent Production/Preview values are a
cutover check, not something to copy blindly.

## Second secret location: admin project

The `admin` Vercel project holds its own copies of production secrets,
including `DATABASE_URL`, `BETTER_AUTH_SECRET` and `ROUT_VAULT_KEK`.
All 28 names: `ADMIN_BOOTSTRAP_TOKEN`, `ALTCHA_HMAC_KEY`, `APP_MODE`, `APP_SESSION_SECRET`, `BETTER_AUTH_SECRET`, `BETTER_AUTH_URL`, `BREVO_ADMIN_EMAIL`, `BREVO_API_KEY`, `BREVO_REPLY_TO_EMAIL`, `BREVO_SENDER_EMAIL`, `BREVO_SENDER_NAME`, `DATABASE_URL`, `NEXT_PUBLIC_APP_URL`, `OWNER_EMAILS`, `PSP_ENCRYPTION_KEY`, `PUBLIC_ORIGIN`, `PUBLIC_SITE_URL`, `ROUT_VAULT_KEK`, `SCALEWAY_ACCESS_KEY`, `SCALEWAY_BUCKET`, `SCALEWAY_CLIENT_BUCKET`, `SCALEWAY_ENDPOINT`, `SCALEWAY_INTERNAL_BUCKET`, `SCALEWAY_REGION`, `SCALEWAY_SECRET_KEY`, `SESSION_SECRET`, `VITE_APP_MODE`, `VITE_PUBLIC_SITE_URL`.
Rotation at cutover must include this project or a back door remains;
the admin surface moves to Infomaniak with `APP_MODE=admin`/`VITE_APP_MODE=admin`
and its own least-privilege secret set, not a copy of the public app set.

## Vercel-only names (set in Vercel, not read by current code)

`APPLE_CLIENT_ID`, `APPLE_CLIENT_SECRET`, `APP_URL`, `BREVO_REPLY_TO_EMAIL`, `BREVO_SENDER_EMAIL`, `BREVO_SENDER_NAME`, `BUNQ_CLIENT_ID`, `BUNQ_CLIENT_SECRET`, `CODE_SCHEMA_LEVEL`, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `EMAIL_FROM`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITLAB_CLIENT_ID`, `GITLAB_CLIENT_SECRET`, `GOOGLE_PRIVATE_KEY`, `GOOGLE_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_WALLET_CLASS_ID`, `GOOGLE_WALLET_ISSUER_ID`, `INFOMANIAK_CLIENT_ID`, `INFOMANIAK_CLIENT_SECRET`, `META_CLIENT_ID`, `META_CLIENT_SECRET`, `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY`, `OAUTH_STATE_SECRET`, `ROUT_PROVIDER_SIGNIN_KEY`, `ROUT_VAULT_KEY`, `S3_ACCESS_KEY`, `S3_BUCKET`, `S3_CLIENT_BUCKET`, `S3_ENDPOINT`, `S3_INTERNAL_BUCKET`, `S3_SECRET_KEY`, `SCALEWAY_BUCKET`, `SCALEWAY_INTERNAL_BUCKET`, `SEND_EMAIL_HOOK_SECRET`, `SESSION_SECRET`, `SMTP_PASS_AUTH`, `SMTP_PASS_SYSTEM`, `SMTP_USER_AUTH`, `SMTP_USER_SYSTEM`, `STEAM_API_KEY`, `TRAKT_CLIENT_ID`, `TWITCH_CLIENT_ID`, `TWITCH_CLIENT_SECRET`, `VITE_STRIPE_PUBLISHABLE_KEY`, `WAKATIME_CLIENT_ID`, `WAKATIME_CLIENT_SECRET`

Dead ones are class `dead-remove` in the JSON (Discord/Meta/Twitch/Trakt/
Wakatime OAuth pairs, `ROUT_VAULT_KEY`, `ROUT_PROVIDER_SIGNIN_KEY`,
`SEND_EMAIL_HOOK_SECRET`, `OAUTH_STATE_SECRET`, `EMAIL_FROM`,
`BUNQ_CLIENT_ID/SECRET`). Wallet/SMTP/provider names read through pick-lists
stay classified optional until their feature is proven on staging.

## Code-only names (read by code, absent in Vercel rout)

`APPLE_WALLET_NFC_PUBLIC_KEY`, `APP_MODE`, `AUTH_GOOGLE_ID`, `AUTH_GOOGLE_SECRET`, `BANKING_WEBHOOK_HMAC_SECRET`, `BLUESKY_ALLOWED_AUTH_SERVERS`, `BOOKING_SIGNING_SECRET`, `BREVO_SMS_SENDER`, `BUNQ_SERVER_PUBLIC_KEY`, `CHROMIUM_PATH`, `CLEANUP_ORIGIN`, `DATABASE_POOL_MAX`, `DATABASE_TLS_CA_PEM`, `DATABASE_TLS_CERT_PEM`, `DATABASE_TLS_KEY_PEM`, `DATABASE_TLS_SERVERNAME`, `DEV`, `DUDECT_CHUNK`, `DUDECT_N`, `DUDECT_ONLY`, `DUDECT_PROGRESS`, `DUDECT_REPORT`, `DUDECT_WARMUP`, `EMAIL_INBOUND_TOKEN`, `ERROR_REPORT_EMAIL`, `FALLBACK_MAIL_API_KEY`, `FALLBACK_MAIL_API_URL`, `GITHUB_PUBLIC_TOKEN`, `GITHUB_TOKEN`, `GOOGLE_ID`, `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET`, `GOOGLE_SECRET`, `GOOGLE_WALLET_SMART_TAP_ISSUER_ID`, `HOST`, `LOVABLE_API_KEY`, `MIGRATION_URL`, `MODE`, `NODE_ENV`, `OIDC_DISCOVERY_URL`, `OMNI_APP_ORIGIN`, `OMNI_DATABASE_URL`, `OMNI_DISPOSABLE_TEST_URL`, `OMNI_EVENTS_URL`, `OMNI_REALTIME_SECRET`, `OMNI_RENDER_HOSTS`, `PAYMENT_BENEFICIARY`, `PIX_CITY`, `PIX_KEY`, `PORT`, `POW_SECRET`, `PROD`, `PROMO_CODES`, `REVIEW_LINK_SECRET`, `ROUT_E2E_ORIGIN`, `ROUT_EVIDENCE_KEK_PREVIOUS`, `ROUT_FORWARD_EMAIL_DOMAIN`, `ROUT_HSTS_PRELOAD`, `ROUT_REDIRECT_URI`, `ROUT_TREASURY_BIC`, `ROUT_ZK_DEV_WASM`, `S3_BUCKET_NAME`, `SCALEWAY_DEFAULT_BUCKET`, `SELFHOST_ENABLED`, `SMS_INBOUND_TOKEN`, `SOVEREIGN_AI_BASE_URL`, `SOVEREIGN_AI_FALLBACK_MODEL`, `SOVEREIGN_AI_MODEL`, `STEAM_WEB_API_KEY`, `STRIPE_SUPPORT_WEBHOOK_SECRET`, `UPI_VPA`, `VERCEL`, `VERCEL_ENV`, `VITE_APP_URL`, `VITE_NEXT_PUBLIC_APP_URL`, `VITE_PUBLIC_SITE_URL`, `WALLET_ASSET_ORIGIN`, `WALLET_ID_SECRET_V2`, `W_IDENTITY_CLIENT_ID`, `W_IDENTITY_CLIENT_SECRET`, `W_IDENTITY_ISSUER`

Includes worker-only, script-only, test-only and alias names. Absence in
Vercel means the feature is off, degraded, or supplied elsewhere today;
staging must enable each deliberately, never by copying a production value.

## Rotation plan at Infomaniak cutover

Rule: rotate, never copy — with one cryptographic exception.

1. **Generate new**: session/HMAC/cron/booking/go-link and app secrets are
   generated fresh in Infomaniak, stored SOPS+age, injected into RAM-only
   tmpfs. Old Vercel values are revoked by deleting the projects after cutover.
2. **Provider-rotate**: OAuth client secrets, API keys, webhook secrets,
   SMTP passwords, Scaleway/Brevo keys (Phase 6 untouched until then) are
   rotated at the provider; callbacks move to the Infomaniak origin.
3. **Split-custody transfer, never blind-rotate**: `ROUT_VAULT_KEK`,
   `ROUT_EVIDENCE_KEK`, `ROUT_SUBJECT_MASTER_KEY`,
   `ROUT_RECOVERY_FACTOR_SECRET`, `ROUT_PROVIDER_PAIRWISE_SECRET`,
   `ROUT_PROVIDER_SIGNING_KEK`, identity/sybil peppers and data-encryption
   keys protect existing data. Rotating them without re-wrap would make
   vault/identity data unreadable. They move once, encrypted, under offline
   split custody, and rotate only through a reviewed re-wrap procedure.
4. **Auth secrets**: rotating `BETTER_AUTH_SECRET`/`NEON_AUTH_COOKIE_SECRET`/
   `APP_SESSION_SECRET` signs everyone out. Better Auth itself stays (it runs
   in-app against PostgreSQL); only the Neon hosting disappears.
   `NEON_API_KEY` and `LOVABLE_API_KEY` are dead and removed.
5. **Remove**: `VERCEL`, `VERCEL_ENV`, `NITRO_PRESET=vercel` branches and all
   `dead-remove`/`alias-deprecated` names after staging proves the canonical
   names. Aliases stay classified until then so nothing breaks silently.
6. **Public/config**: recreated per environment; staging values differ
   (origins, test keys, `ROUT_HSTS_PRELOAD` off until edge is proven).

## Owner column

Every row in `docs/env-inventory.json` carries `owner` (rout-app, omni-worker,
postgres, provider, scaleway-phase6, brevo-phase6, ...) and `rotation`.
Worker secrets are a separate least-privilege set: the Omni-worker never
receives app secrets.
