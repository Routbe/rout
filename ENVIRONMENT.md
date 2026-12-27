# Environment variables

## Deploy (own infrastructure only)

There is no vendor build target: `scripts/nitro-target.ts` refuses any
Nitro preset other than `node-server`, and there is no vendor config
file in the repo (gate: `src/test/code-zero-vendor-gate.test.ts`).
Build with `bun run build:selfhost` (release-env check via
`scripts/check-release-env.ts` where applicable, then a self-contained
`dist/`), run behind the own Caddy edge (see `docs/SELFHOST.md` and
`infra/single-sovereign/`). Custom domains and root-subdomain claims
point at `edge.rout.be` (CNAME, or ALIAS/ANAME flattening at the apex);
no vendor DNS target is published. Cron jobs run from
`scripts/cron-schedule.ts` + `deploy/systemd/rout-cron-*.timer`, never
from a vendor scheduler. Migrations are reviewed and applied
separately, never automatically in a build.

## Required for release validation

- `BOOKING_SIGNING_SECRET` — Server-only random secret, at least 32 characters. Signs booking accept/decline links (v3 tokens); required for those links, with no fallback to `BETTER_AUTH_SECRET`.
- `DATABASE_URL` — Server-only Neon PostgreSQL URL, the only runtime database path (standard PostgreSQL protocol, TLS enforced: `sslmode=require` is always applied). Configure it in Vercel Production (and Preview when used), then redeploy; a build-only variable cannot supply a running server.
- `PUBLIC_ORIGIN` — Canonical authentication origin. Valid HTTPS URLs are normalized to their origin, including URLs with trailing slashes or paths. Invalid formatting warns rather than blocking compilation.

## Additional runtime requirements (not build gates)

- `BETTER_AUTH_SECRET` — Signs sessions. 32+ random characters, identical on every deploy (changing it signs everyone out).
- `BETTER_AUTH_URL` — Public base URL, e.g. https://rout.be (no trailing slash).
- `NEXT_PUBLIC_APP_URL` — Same public URL; used for auth callbacks and links in emails.
- `PUBLIC_SITE_URL` — Public URL used in share links and metadata.
- `PUBLIC_ORIGIN` takes precedence over legacy authentication URL aliases for callbacks, trusted origins and passkeys. Cookies remain Secure, HttpOnly, SameSite=Lax and host-only.

## Database at runtime

- Both database transports, Better Auth sessions, and ALTCHA replay checks use the same atomic adapter. Every batch switches to `rout_app`, sets transaction-local caller context, and verifies the role is neither owner, superuser, nor RLS-bypassing. The database must contain the reviewed schema and grant the runtime login permission to use `rout_app`; code never invents missing credentials or bypasses this guard.
- `MIGRATION_URL` — Owner-level Neon URL for the admin scripts in `scripts/` (migrations, schema snapshot, history and definer checks, RLS audit). Never a runtime credential; never set it on the app server.
- `DATABASE_TLS_CA_PEM` — Optional PEM bundle of our own internal CA. While unset (with the three names below), every database client (web runtime, Omni worker, admin scripts) keeps today's `ssl: "require"` behaviour and the Neon runtime is unchanged. Once set, those connections become verify-full against this CA: the server certificate must chain to it and match the `DATABASE_URL` host, with no fallback. A partial, invalid or expired setting, or an `sslmode` in `DATABASE_URL` other than `verify-full`, refuses the connection before any socket opens. Not a secret, but integrity-critical: deliver it with the runtime secrets (SOPS/tmpfs), never commit it. Single-line env files use literal `\n` escapes.
- `DATABASE_TLS_CERT_PEM` / `DATABASE_TLS_KEY_PEM` — Optional mTLS client certificate and its unencrypted private key; set both or neither, and only together with `DATABASE_TLS_CA_PEM`. The key is a secret. PostgreSQL must enforce it with `clientcert=verify-full` in `pg_hba.conf`, otherwise it is merely offered.
- `DATABASE_TLS_SERVERNAME` — Optional exact DNS name to verify the server certificate against when it differs from the `DATABASE_URL` host (internal alias or PgBouncer name). No wildcard, port or IP address.

## Release verification

Run `bun run release:check` in a secure environment with the intended deployment settings. It prints only missing setting names and configuration errors, never values. Run `bun run test -- --maxWorkers=2` and `bunx tsgo --noEmit` before release. Required setting presence is not evidence that credentials work.

The release validator requires only DATABASE_URL and PUBLIC_ORIGIN. The runtime reads credentials lazily; passing a release check is not evidence of database reachability. Use your actual HTTPS domain and register its callbacks with each enabled provider. Keep signing/encryption keys stable when deployments share a database. Use a separate isolated database and matching keys for an independent preview environment.

### Known release blockers

- The current linked Neon connection uses an owner role and is rejected; link a `rout_app` connection before testing authenticated flows.
- Better Auth uses the shared Kysely atomic adapter with interactive transactions disabled. Real signup/sign-in/callback tests on Vercel are required before declaring authentication release-ready; never fake `BEGIN`/`COMMIT` success.
- Storage, mail delivery, payments, Wallet signatures and provider callbacks require real credentials and an end-to-end check on the deployed domain.
- The Vercel account, domain/DNS, production secret values and deployed build output have not been inspected here.

## Secrets (32+ random characters each)

- `APP_SESSION_SECRET` — Server-only random secret.
- `ROUT_AUDIT_PINNED_PUBLIC_KEYS` / `ROUT_AUDIT_HMAC_VERIFY_SECRET` — Operator-only, for `scripts/audit-checkpoint-verify.ts` run outside the app: comma-separated pinned Ed25519 public keys (base64url) and the legacy HMAC secret in verify-only custody. Never set either on the app server; the verify secret in the app environment could forge legacy-shaped checkpoints.
- `ROUT_AUDIT_REQUIRE_ED25519` — Optional, not a secret. Set to `1` at the Ed25519 cutover: HMAC checkpoint signing is then refused outright, so the legacy secret can leave the app environment. Any value other than `1`/`0`/unset fails the checkpoint run.
- `ROUT_AUDIT_UA_SALT` — Server-only random secret salting audit user-agent hashes, separate from every checkpoint signing key. Without it a domain-separated derivation of `BETTER_AUTH_SECRET` is used; without either the UA hash is omitted. Generate fresh at cutover; never copy the legacy signing secret into it (that would keep a checkpoint-forging value in the app environment). Changing it changes UA hashes (correlation discontinuity, accepted at migration).
- `SESSION_SECRET` — Server-only random secret.
- `OAUTH_STATE_SECRET` — Server-only random secret.
- `MASTODON_STATE_SECRET` — Server-only random secret. Seals the Mastodon OAuth state (AES-GCM).
- `MASTODON_STATE_SECRET_PREVIOUS` — Optional, verify/open-only dual-secret slot: at rotation move the old `MASTODON_STATE_SECRET` here so in-flight sign-ins still open; remove after the overlap. Never seals.
- `NEON_AUTH_COOKIE_SECRET` — Server-only random secret.
- `BOOKING_TOKEN_SECRET` — Older dedicated alias for the booking signing secret, at least 32 characters. Used for signing only when `BOOKING_SIGNING_SECRET` is unset; during rotation it may hold the previous dedicated secret so outstanding v3 links keep verifying. Legacy (pre-v3) links verify against the dedicated secrets or `BETTER_AUTH_SECRET`, only until their own expiry (14 days).
- `GO_LINK_SECRET` — Server-only random secret, 32+ characters. The only key that signs `/go` links and referral invite proofs (version-tagged `v2.` signatures); there is no fallback to session/auth/database secrets, and signing fails closed without it.
- `GO_LINK_SECRET_PREVIOUS` — Optional, verify-only. At rotation, move the old `GO_LINK_SECRET` value here and put a fresh value in `GO_LINK_SECRET`: untagged legacy links keep verifying under the previous secret until the explicit sunset `2027-12-23T00:00:00Z` (`GO_LINK_LEGACY_SUNSET` in `src/lib/go-link.server.ts`), after which they land on the confirmation page. Remove this variable at the sunset; it never signs.
- `ALTCHA_HMAC_KEY` — Server-only random secret. Signs proof-of-work challenges.
- `ALTCHA_HMAC_KEY_PREVIOUS` — Optional, verify-only dual-secret slot: at rotation move the old `ALTCHA_HMAC_KEY` here so proofs already being solved still verify; remove after the overlap. Never signs.
- `CONTACT_HASH_SALT` — Server-only random secret.
- `BOOKING_HMAC_KEY` — Server-only random secret, at least 32 characters; hashes external calendar event ids into busy blocks (booking engine, hash v2). Required for calendar sync, which fails closed without it; there is no fallback to `CONTACT_HASH_SALT`.
- `BOOKING_HMAC_KEY_PREVIOUS` — Optional, verify-only dual-secret slot: at rotation move the old `BOOKING_HMAC_KEY` here and put a fresh value in `BOOKING_HMAC_KEY`, so busy-block provider ids minted under either key verify during the overlap; remove after every calendar has re-synced under the new key. Never hashes new busy blocks. A short (<32 chars) value is ignored, and this slot alone does not configure calendar sync.
- `ADMIN_BOOTSTRAP_TOKEN` — Server-only random secret.
- `CRON_SECRET` — Required for Vercel's scheduled cleanup; Vercel sends a bearer header. Avoid query-string secrets.
- `READYZ_TOKEN` — Internal readiness shield for `/api/readyz` (zero-Vercel runtime): at least 32 characters, sent as `Authorization: Bearer` by the container healthcheck/load balancer only. Required on self-host (compose refuses to start without it). On Vercel leave it unset or set it for an internal monitor; without it `/api/readyz` answers nobody there. Never a query-string secret.
- `ROUT_DB_ROLE_SPLIT` — Optional, not a secret. Set to `1` only after migration `db/0309` is applied and the `DATABASE_URL` session login is a member of `rout_auth`/`rout_system` (on Neon 0309 grants that to `neondb_owner`). Better Auth batches then run as `rout_auth` and signing-key/mastodon system calls as `rout_system` instead of `rout_app`. Leave unset before 0309; the batch guard fails closed if the role switch cannot land.
- `ROUT_DEVICE_BINDING` — Optional, not a secret. Set to `1` to enforce device-bound sessions (DBSC + WebCrypto fallback, `docs/security/DEVICE-BINDING.md`): post-login DBSC registration is advertised, sensitive sudo actions need a live bound cookie, and a bound session without device proof gets step-up instead of a silent pass. Leave unset while devices enrol; enrolment endpoints work either way.
- `DATABASE_AUTH_URL` / `DATABASE_SYSTEM_URL` — Optional secrets, self-host only. With `ROUT_DB_ROLE_SPLIT=1`, Better Auth batches use the auth login and system-definer calls the system login; each login is a member of exactly one capability role (`rout_auth` resp. `rout_system`, INHERIT FALSE), so no batch can `SET ROLE` sideways. Unset keeps the single `DATABASE_URL` login. Setting either without `ROUT_DB_ROLE_SPLIT=1` fails closed. See `docs/SELFHOST-PG18-CUTOVER.md`.
- `ROUT_SESSION_HARDENING` — Optional, not a secret. Set to `1` only after migration `db/0331` is applied: session tokens then rotate on every hourly refresh (reuse of a rotated-out token revokes the session) and every bridged request is checked against the session's context anchor (IP prefix + user-agent family; hard drift needs a fresh step-up). Leave unset before 0331; with it set and the schema missing, session checks fail closed. The token-hash storage layer itself is always on and needs no flag.
- `TELEGRAM_BOT_TOKEN` — Server-only BotFather token for the phone-verification bot (`/api/public/telegram/webhook`).

## Sign-in providers (optional; tile shows a notice when missing)

- `GOOGLE_CLIENT_ID` — OAuth app credential.
- `GOOGLE_CLIENT_SECRET` — OAuth app credential.
- `APPLE_CLIENT_ID` — OAuth app credential.
- `APPLE_CLIENT_SECRET` — OAuth app credential. Static fallback only: prefer minting from the .p8 triple below (a pre-minted JWT expires within 6 months).
- `APPLE_SIGNIN_TEAM_ID` / `APPLE_SIGNIN_KEY_ID` — Apple Developer Team ID and the Key ID of the Sign-in-with-Apple .p8 key. With `APPLE_SIGNIN_PRIVATE_KEY_P8` set, the app mints the ES256 client-secret JWT itself (150-day validity, re-minted automatically).
- `APPLE_SIGNIN_PRIVATE_KEY_P8` — Server-only secret: contents of the Sign-in-with-Apple .p8 private key (PEM, `\n` escapes accepted). Rotation is additive — deploy a new key, prove sign-in, then revoke the old key in the Apple Developer portal; revoking is what untaints an exposed key.
- `APPLE_APP_BUNDLE_IDENTIFIER` — OAuth app credential.
- `GITHUB_CLIENT_ID` — OAuth app credential.
- `GITHUB_CLIENT_SECRET` — OAuth app credential.
- `GITHUB_TOKEN` (alias `GITHUB_PUBLIC_TOKEN`) — optional server-side token so keyless GitHub profile cards avoid rate limits.
- `GITLAB_CLIENT_ID` — OAuth app credential.
- `GITLAB_CLIENT_SECRET` — OAuth app credential.
- `INFOMANIAK_CLIENT_ID` — OAuth app credential.
- `INFOMANIAK_CLIENT_SECRET` — OAuth app credential.
- `PROTON_CLIENT_ID`, `PROTON_CLIENT_SECRET`, `PROTON_DISCOVERY_URL` — Proton OIDC (scopes openid profile email); callback `/api/auth/oauth2/callback/proton`. Proton offers no public OIDC for third parties yet; stays inactive until all three are set.
- `OIDC_CLIENT_ID` — External Keycloak-compatible provider credential (optional).
- `OIDC_CLIENT_SECRET` — External Keycloak-compatible provider credential (optional).
- `OIDC_DISCOVERY_URL` — External Keycloak-compatible provider credential (optional). Without all three, "ROUT ID" uses our own native OIDC provider (`/.well-known/openid-configuration`, first-party PKCE client `rout_native_self`, db/78) — no external keys needed.

## Login via ROUT (provider role)

- `ROUT_PROVIDER_PAIRWISE_SECRET` — Server-only, 32+ random characters, immutable across deployments. HMAC secret for pairwise OIDC subjects. Rotating it changes every pairwise identity; never derive it from the signing KEK or client secrets.

- `ROUT_CLIENT_ID` — ROUT as identity provider.
- `ROUT_CLIENT_SECRET` — ROUT as identity provider.
- `ROUT_API_KEY` — ROUT as identity provider.

## File storage (Scaleway)

- `SCALEWAY_ACCESS_KEY` — Scaleway Object Storage.
- `SCALEWAY_SECRET_KEY` — Scaleway Object Storage.
- `SCALEWAY_ENDPOINT` — Scaleway Object Storage.
- `SCALEWAY_REGION` — Scaleway Object Storage.
- `SCALEWAY_DEFAULT_BUCKET` — Scaleway Object Storage.
- `SCALEWAY_CLIENT_BUCKET` — Member profile photos and uploaded media, plus per-member key documents: `users/<uid>/prekey-bundle.json` and `users/<uid>/booking-key.json`, and sealed profile-card requests at `users/<uid>/inquiries/<pid>.json`. Without it no host can publish a booking key, so every booking page and every profile-card request form refuses new requests (`host_key_missing`).
- `SCALEWAY_INTERNAL_BUCKET` — ROUT-owned assets; never member uploads.

## Email

- `BREVO_API_KEY` — Transactional email / forwarding.
- `BREVO_SENDER_EMAIL` — Transactional email / forwarding.
- `BREVO_SENDER_NAME` — Transactional email / forwarding.
- `BREVO_REPLY_TO_EMAIL` — Transactional email / forwarding.
- `BREVO_ADMIN_EMAIL` — Transactional email / forwarding.
- `BREVO_SMS_SENDER` — Transactional email / forwarding.
- `EMAIL_FROM` — Transactional email / forwarding.
- `CONTACT_ADMIN_EMAIL` — Transactional email / forwarding.
- `ADMIN_EMAIL` — Transactional email / forwarding.
- `OWNER_EMAILS` — Transactional email / forwarding.

## Payments

- `STRIPE_SECRET_KEY` — Payments and payouts.
- `STRIPE_PUBLISHABLE_KEY` — Payments and payouts.
- `STRIPE_WEBHOOK_SECRET` — Payments and payouts.
- `STRIPE_WEBHOOK_SECRET_PREVIOUS` / `STRIPE_SUPPORT_WEBHOOK_SECRET_PREVIOUS` — Optional, verify-only dual-secret slots for webhook-secret rolls with delayed expiry: events signed under either secret verify during the overlap; remove after Stripe expires the old secret. Never sign.
- `BUNQ_API_KEY` — Payments and payouts.
- `BUNQ_ENV` — Payments and payouts.
- `BUNQ_OAUTH_CLIENT_ID` — Payments and payouts.
- `BUNQ_OAUTH_CLIENT_SECRET` — Payments and payouts.
- `BUNQ_PRIVATE_KEY` — Payments and payouts.
- `BUNQ_PUBLIC_KEY` — Payments and payouts.
- `BANKING_WEBHOOK_SECRET` — Payments and payouts.
- `BANKING_WEBHOOK_SECRET_PREVIOUS` — Optional, verify-only dual-secret slot: at rotation move the old `BANKING_WEBHOOK_SECRET` here and put a fresh value in `BANKING_WEBHOOK_SECRET`, so banking notifications presented under either secret verify during the overlap; remove after the sender flip is proven. Never presented by rout itself. A short (<16 chars) value is ignored, and this slot alone does not configure the endpoint.
- `BANKING_WEBHOOK_HMAC_SECRET` — Payments and payouts.
- `PAYMENT_BENEFICIARY` — Payments and payouts.
- `PIX_KEY` — Payments and payouts.
- `PIX_CITY` — Payments and payouts.
- `UPI_VPA` — Payments and payouts.
- `PROMO_CODES` — Payments and payouts.

## Company details (invoices)

- `ROUT_COMPANY_NAME` — Shown on invoices.
- `ROUT_COMPANY_ADDRESS` — Shown on invoices.
- `ROUT_VAT_NUMBER` — Shown on invoices.
- `ROUT_BILLING_EMAIL` — Shown on invoices.

## Notifications

- `KCHAT_WEBHOOK_URL` — kChat alerts.
- `KCHAT_USERNAME` — kChat alerts.

## Details

## PSP_ENCRYPTION_KEY
Server-only. AES-256-GCM key material for creator PSP secrets (`psp_credentials`). At least 32 random characters. Env-KEK mode only (Vercel bridge): in Phase 5 `openbao-transit` mode this variable must be absent and PSP secrets are DEK-enveloped under OpenBao Transit instead. Never set on the admin deployment. See `docs/security/OPENBAO-TRANSIT.md`.

## ROUT_KEK_PROVIDER / OPENBAO_*
Server-only key-custody switch (`src/lib/kek/kek-provider.server.ts`). Unset or `env` keeps the static `ROUT_VAULT_KEK` / `PSP_ENCRYPTION_KEY` behaviour (Vercel bridge). `openbao-transit` (Phase 5 only) envelope-encrypts via OpenBao Transit and refuses to run while a static KEK is still set; any other value refuses every KEK operation. Transit mode needs `OPENBAO_ADDR` (https origin, app-net), `OPENBAO_ROLE_ID_FILE` and `OPENBAO_SECRET_ID_FILE` (AppRole credentials on tmpfs, never env values), optionally `OPENBAO_TRANSIT_MOUNT` (default `transit`) and `OPENBAO_CA_FILE` (internal CA). None of these belong on Vercel or on the admin deployment. See `docs/security/OPENBAO-TRANSIT.md`.

## MIGRATION_URL
Owner connection used only by the admin scripts (never at runtime or in a build).

## GITLAB_ISSUER
Optional GitLab server URL (default https://gitlab.com, no trailing slash). Set for self-managed GitLab.

## GITLAB_REDIRECT_URI
Optional. Defaults to <BETTER_AUTH_URL>/api/auth/callback/gitlab (e.g. https://rout.be/api/auth/callback/gitlab). Must match the GitLab application exactly.

## OAUTH_CLIENT_SECRET_PEPPER
Optional, server-only, 32+ random characters. Pepper for "Login met ROUT" client-secret hashes. Falls back to the auth secret. Changing it invalidates every app secret created since (rotate them in the console).

## ROUT_PROVIDER_SIGNING_KEK
Server-only, 32+ random characters, identical on every deployment that shares the database (Vercel Production + Preview and the Lovable preview). Key-encryption key for the "Login met ROUT" signing keys: each private key is stored AES-256-GCM sealed with a per-key key derived via HMAC from this value. Without it a KEK is derived from the auth secret (with a warning). Changing it makes the next signature rotate to a new key automatically; tokens from the old key stay valid for 48 hours. After every deployment runs the sealed-key code, run `bun scripts/seal-signing-keys.ts` once to replace the legacy plaintext key.

## SMS_PROVIDER
Optional: `android-gateway` (default), `twilio` or `brevo`. Without the keys below, phone verification shows "not configured" and sends nothing.

## SMS_API_KEY
Server-only. Android gateway bearer token, Brevo API key, or Twilio `<AccountSID>:<AuthToken>`.

## SMS_SENDER_ID
Sender name or number (required for Twilio and Brevo).

## SMS_GATEWAY_URL
sms-gate.app base URL, e.g. `https://api.sms-gate.app` (cloud). `/3rdparty/v1/message` is appended; body `{phoneNumbers, textMessage:{text}, deviceId}`.

## SMS_GATEWAY_USER / SMS_GATEWAY_PASSWORD / SMS_GATEWAY_DEVICE_ID
Server-only. Cloud-server username/password and device id from the SMS Gateway Android app (basic auth).

## SMS_ALLOW_INTERNATIONAL
Optional `true`: also send outbound SMS to non-Belgian numbers (default: only +32; others verify via Telegram/inbound SMS).

## SMS_INBOUND_TOKEN
Server-only random token; set the sms-gate.app `sms:received` webhook to `https://rout.be/api/public/sms/inbound?token=<value>`.

## PHONE_ENCRYPTION_KEY
Server-only, 32+ random characters. Encrypts stored phone numbers (AES-GCM) and hashes codes.

## SPOTIFY_CLIENT_ID / SPOTIFY_CLIENT_SECRET
Live Presence (Studio → Verbindingen & Integraties). Create an app at developer.spotify.com/dashboard and add the redirect URI `<PUBLIC_SITE_URL>/api/public/spotify/callback`. Needs `PSP_ENCRYPTION_KEY` too (tokens are encrypted).

## Identity verification (KYC)
- `IDENTITY_HASH_PEPPER` — Server-only random secret used to HMAC provider person IDs into `unique_human_id`. Never rotate after launch (would break the 1-person rule).
- `W_IDENTITY_ISSUER`, `W_IDENTITY_CLIENT_ID`, `W_IDENTITY_CLIENT_SECRET` — W Identity OIDC client. Redirect URI: `https://rout.be/api/public/identity/w-callback`.
- `DIDIT_API_KEY`, `DIDIT_WORKFLOW_ID`, `DIDIT_WEBHOOK_SECRET` — Didit passport scan. Webhook URL: `https://rout.be/api/public/identity/didit-webhook`. Max 500 successful scans per month.

## Cron schedule
`vercel.json` schedules `/api/public/cron/cleanup-assets` (daily, removes expired `user_assets` and `shared_files` from storage and database), plus expired ALTCHA rows, security codes and the DNS check — one daily job, since Vercel Hobby allows only one. Codes are also purged lazily on issue, ALTCHA on ~5% of challenges, and integration statuses refresh on visit (stale-while-revalidate). Vercel sends `Authorization: Bearer $CRON_SECRET`. On other hosts call the same URLs from any scheduler with that header (or `x-cron-secret`); `cleanup-assets` and `purge-shared-files` accept only `CRON_SECRET`, compare in constant time and never accept the secret in the URL. Each run drains expired files oldest-first for up to ~20 s, keeps rows whose storage delete failed for the next run, and reports `more: true` when work remains.

## Telegram
Register the webhook once with `TELEGRAM_BOT_TOKEN=... bun scripts/telegram-set-webhook.ts https://rout.be` (secret token is derived from the bot token).

- `S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET_NAME`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` — Generic aliases for the Scaleway variables above (used when the SCALEWAY_* name is unset). Badge/crest uploads go here, public-read.

## Snapchat (Snap Kit)

- `SNAPCHAT_CLIENT_ID`, `SNAPCHAT_CLIENT_SECRET` — Snap Kit Login Kit + Bitmoji Kit. Redirect URI is fixed to `https://rout.be/api/public/snapchat/callback` (from `SITE_ORIGIN`, never the request host); register exactly that in Snap Kit. No location/Snap Map is ever used.

## Deployment mode (admin split)

- `VITE_APP_MODE` — Required build-time pin on Vercel (`bun run build:vercel` refuses an unpinned build). `public` on rout.be: admin routes are excluded from the build and /admin + /api/admin are a hard 404 at the server edge. `admin` on rout.dlp.li: only that exact host is answered (every other host, `*.vercel.app` included, is a hard 421), only portal + sign-in routes are built, cron endpoints are excluded and hard-404, no social login, and every response carries `X-Robots-Tag: noindex, nofollow, noarchive`. Unset = everything served (local dev only). See docs/security/ADMIN-ISOLATION.md.
- `APP_MODE` — Optional server-side copy of the same value; when set it must match `VITE_APP_MODE` or the Vercel build fails.

## VITE_PUBLIC_SITE_URL
Public site base URL (e.g. https://rout.be) used for stamp claim links created on the admin portal. Optional; defaults to https://rout.be in admin mode.

## YouTube vault
Reuses `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` and `PSP_ENCRYPTION_KEY`. Add redirect URI `https://rout.be/api/public/youtube/callback` in Google Cloud and enable YouTube Data API v3.

- `ROUT_AUDIT_SIGNING_SECRET` — Legacy HMAC key for daily audit checkpoints, pre-migration mode only (used only while no Ed25519 key is configured and `ROUT_AUDIT_REQUIRE_ED25519` is unset). After the cutover: remove it from the app environment/bundle and keep the value in verify-only custody outside the app as `ROUT_AUDIT_HMAC_VERIFY_SECRET` (below) — never rotate or discard it, or pre-migration checkpoints become unverifiable. It no longer salts UA hashes.
- `ROUT_AUDIT_SIGNING_PRIVATE_KEY` — Ed25519 private key (PKCS#8, base64 or PEM) signing daily audit checkpoints (`/api/public/cron/audit-checkpoint`) asymmetrically. When configured it is the only signer: the legacy HMAC secret can never sign a new checkpoint and a broken key fails the run instead of falling back. Each checkpoint carries the public key plus a derived key id (`keyId`, fingerprint of the public key). Generate offline (`openssl genpkey -algorithm ed25519`), keep the public key pinned wherever checkpoints are verified.
- `ROUT_AUDIT_ANCHOR_URL` / `ROUT_AUDIT_ANCHOR_TOKEN` — optional external append-only anchor: the signed daily checkpoint is POSTed here (https, Bearer token when set) and the checkpoint run fails if anchoring fails. Point this at storage outside the production database (e.g. object storage with Object Lock).
- `ROUT_TLOG_APPEND_URL` — https append endpoint of the C2SP transparency log for `scripts/audit-anchor-worker.ts` (audit-chain-head anchoring, db/0333); without it the worker exits non-zero and anchors nothing.

- `STEAM_WEB_API_KEY` — optional; Steam live card. Without it the card stays hidden.

## Private e-mail relay (Login met ROUT)
- `EMAIL_INBOUND_TOKEN` — shared token in the Brevo Inbound Parsing webhook URL: `https://<site>/api/public/email-forward?token=<value>`. Without it the endpoint answers 401.
- `ROUT_FORWARD_EMAIL_DOMAIN` — optional; relay domain (default `mail.rout.be`). Its MX must point to Brevo inbound.
- Uses `ROUT_PROVIDER_PAIRWISE_SECRET` to derive relay addresses and `BREVO_API_KEY` to forward.

## Wallet passes
- Apple: `APPLE_WALLET_PASS_TYPE_ID`, `APPLE_WALLET_TEAM_ID`, `APPLE_WALLET_CERT_PEM` (Pass Type ID certificate), `APPLE_WALLET_KEY_PEM` (its private key), optional `APPLE_WALLET_KEY_PASSPHRASE`, `APPLE_WALLET_WWDR_PEM` (Apple WWDR G4). PEM values may use `\n` escapes.
- Google: `GOOGLE_WALLET_ISSUER_ID`, `GOOGLE_WALLET_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_WALLET_PRIVATE_KEY` (service account PKCS#8 key).
- Also accepted: `APPLE_PASS_TYPE_ID`, `APPLE_TEAM_ID`, `APPLE_PASS_CERTIFICATE`, `APPLE_PASS_KEY`, `APPLE_PASS_KEY_PASSPHRASE`, `APPLE_WWDR_CERTIFICATE`, and `GOOGLE_WALLET_SERVICE_ACCOUNT` (the full service-account JSON) instead of the Google email + key.
- Missing or partial values switch that wallet off: the share menu shows a friendly fallback and `/api/wallet/...` answers 503 with an unsigned demo payload.

## Selective disclosure & music
- `ROUT_SYBIL_PEPPER` — Server-only HMAC pepper for per-app human nullifiers and disclosure IP hashes. Keep the existing live value across deployments: changing it changes the app's uniqueness identifiers.
- `LASTFM_API_KEY` — Optional Last.fm API credential for the first-party 30-second music relay. Without it no live track is returned. Visitors never call Last.fm directly.

## Schema drift & checksums (Cluster E, 2026-10-31)

- Live Neon weekt op negen punten af van de migration replay (RLS-grants en een
  audit-sequence). Delta-migratie `db/0143_schema_grants_alignment.sql` lijnt
  de grants declaratief uit (rol `rout_app`, deny-by-default voor server-only
  tabellen). Historische migraties zijn immuut en worden nooit aangepast.
- De checksum van historische `91_shadowban.sql` wijkt af van de live
  registratie. Oorzaak: het bestand is na live-applicatie ooit herschreven.
  De drift wordt gerapporteerd maar nooit stil hersteld; de live staat blijft
  leidend en correcties lopen uitsluitend via nieuwe delta-bestanden.

## Server keys read by code (added 2026-11-15)

Every value below is server-only, never `VITE_`-prefixed, and must stay identical across deployments that share the Neon database (changing it makes existing data unreadable or links invalid). Missing keys fail closed: the feature refuses, nothing falls back to a weaker key.

- `ROUT_VAULT_KEK` — Master KEK of the server vault (`src/lib/vault/server-kek.ts`): 64–512 characters `[A-Za-z0-9]`. Only wraps the server vault's RVE1 seed (AES-256-GCM, `vault_enclave.server_keys`); `vtk_`/`sdm_` tokens cannot be opened without it. Missing → `vault_kek_missing`. Never rotate without a reviewed re-wrap. Env-KEK mode only: Phase 5 `openbao-transit` mode must not carry it, and the admin deployment never does (`docs/security/OPENBAO-TRANSIT.md`).
- `ROUT_RECOVERY_FACTOR_SECRET` — Server guardian factor of recovery (`src/lib/recovery/server-factor.server.ts`): 64–512 characters `[A-Za-z0-9]`, HKDF per member. Opens exactly one recovery share, never two. Missing → `recovery_factor_secret_missing`; changing it invalidates every server share.
- `ROUT_SUBJECT_MASTER_KEY` — OAuth subject vault (`src/lib/oauth/subject-vault.server.ts`), at least 32 characters. Missing → `subject_master_missing`.
- `SUBSCRIBER_ENCRYPTION_KEY` — Encrypts newsletter subscriber addresses outside the database (`src/lib/subscribers/subscriber-crypto.server.ts`).
- `QA_HMAC_SECRET` — Master for anonymous-question purpose keys (sender, abuse, rate-limit buckets; `src/lib/qa/privacy-keys.server.ts`).
- `CARD_LIVENESS_SECRET` — ROUT Card live-code key, at least 32 characters (`src/lib/wallet/card-liveness.server.ts`).
- `WALLET_ID_SECRET` — Wallet v1 secret, at least 32 characters: verify/lookup of already-issued Sovereign Key passes (`key_` serial, `rk1.` NFC token, `rout:wk:` TOTP QR) and the profile card number/serial derivation. Once `WALLET_ID_SECRET_V2` is set it never mints a new key pass.
- `WALLET_ID_SECRET_V2` — Wallet v2 secret, at least 32 characters and different from `WALLET_ID_SECRET`: every new or reissued Sovereign Key pass (`key2_` serial, `rk2.` NFC token, `rout:wk2:` TOTP QR). Unset keeps issuance on v1 (deploy-before-provision); set but weak or equal to v1 refuses key issuance (fail closed). Generate fresh at cutover, never copy from Vercel; retire v1 only after issued v1 passes are replaced.
- `WALLET_ASSET_ORIGIN` — Optional `https://` origin for wallet pass images; defaults to the public site.
- `POW_SECRET` — Proof-of-work challenge HMAC, at least 32 characters; falls back to `BETTER_AUTH_SECRET`.
- `ROUT_AGENT_PROVIDER_EGRESS_CIDRS` — Optional comma-separated CIDR list of recognised AI-provider egress ranges (e.g. `203.0.113.0/24,2001:db8::/32`). Anonymous agent sandboxes from those networks get the roomier provider quota/velocity bucket (db/0314, `src/lib/agent/egress-bucket.ts`); unset or invalid entries fail closed to the strict unknown bucket. Not a secret; keep it current with the providers' published ranges.
- `PUBLIC_REF_SECRET` — Legacy pr1/tx open-only during rotation.
- `PUBLIC_REF_SECRET_V2` — Seals pr2/tx2 public references when set (>=32, distinct); weak/identical fails closed.
- `REVIEW_LINK_SECRET` — Signs review decision links, at least 32 characters.
- `AUTH_SECRET` — Alias of `BETTER_AUTH_SECRET`.
- `BLUESKY_ALLOWED_AUTH_SERVERS` — Optional comma-separated extra https origins for Bluesky sign-in.

## Mail transport (added 2026-11-15)
- `MAIL_PROVIDER` — `smtp` (default, Infomaniak) or `brevo` (temporary fallback, strictly `@send.rout.be`). `postmark` was removed and fails closed.
- `SMTP_HOST` (default `mail.infomaniak.com`), `SMTP_PORT` (default 465), `SMTP_USER_AUTH` / `SMTP_PASS_AUTH` (auth mailbox), `SMTP_USER_SYSTEM` / `SMTP_PASS_SYSTEM` (system mailbox).
- `ERROR_REPORT_EMAIL` — Recipient of automatic error reports; falls back to `ADMIN_EMAIL`, then the contact address.
- `MAIL_TRANSPORT` — uniform sovereign transport (Phase 6A exit): exactly `6a-direct` (own Stalwart submission) or `infomaniak-smtp`; any other value fails closed with no Brevo/Postmark fallback. When unset, legacy `MAIL_PROVIDER` applies during the staged cutover. See `docs/security/MAIL-EXIT-6A.md`.
- `MAIL_6A_SMTP_HOST`, `MAIL_6A_SMTP_PORT` (465/587), `MAIL_6A_USER_AUTH` / `MAIL_6A_PASS_AUTH`, `MAIL_6A_USER_SYSTEM` / `MAIL_6A_PASS_SYSTEM` — Stalwart submission for `6a-direct`; host and passwords have no defaults.
- `MAIL_ALIAS_PROVIDER` — only `stalwart` (own 6A alias engine via `MAIL_6A_ALIAS_ENDPOINT` + `MAIL_6A_ALIAS_TOKEN` sidecar contract) selects a provider; unset/empty disables alias provisioning (aliases stay `pending`) and any other value fails closed. There is no third-party alias provider and no code default.

## Ghost Mode rewrite (sovereign AI, added 2026-11-15)
- `SOVEREIGN_AI_API_KEY` with either `INFOMANIAK_AI_PRODUCT_ID` (Infomaniak AI Tools) or `SOVEREIGN_AI_BASE_URL` (any OpenAI-compatible https endpoint); optional `SOVEREIGN_AI_MODEL`, `SOVEREIGN_AI_FALLBACK_MODEL`. Not configured → the rewrite is unavailable; text is never logged.

## Omni media worker (worker/, separate host)
- `OMNI_DATABASE_URL`, `OMNI_APP_ORIGIN`, `OMNI_EVENTS_URL`, `OMNI_REALTIME_SECRET`, `OMNI_RENDER_HOSTS`, `CHROMIUM_PATH`, `HOST`, `PORT` — read only by the worker daemon (see `worker/README.md`), never by the web app. The worker additionally reads the shared `DATABASE_TLS_CA_PEM`, `DATABASE_TLS_CERT_PEM`, `DATABASE_TLS_KEY_PEM` and `DATABASE_TLS_SERVERNAME` names above from its own environment, under the same gate.

- `STORAGE_PROVIDER` — unset (legacy S3/Scaleway resolution), `scaleway`, or `infomaniak` (Infomaniak Object Storage with mandatory OpenBao Transit envelope encryption; unknown values fail closed). Infomaniak mode requires `INFOMANIAK_S3_ACCESS_KEY_ID` / `INFOMANIAK_S3_SECRET_ACCESS_KEY`, `INFOMANIAK_S3_ENDPOINT` (HTTPS, Infomaniak host), `INFOMANIAK_S3_REGION`, `INFOMANIAK_S3_CLIENT_BUCKET` / `INFOMANIAK_S3_INTERNAL_BUCKET` / `INFOMANIAK_S3_DEFAULT_BUCKET`, plus `OPENBAO_ADDR`, `OPENBAO_TOKEN` and optional `OPENBAO_TRANSIT_KEY` (default `rout-storage`). See `docs/security/STORAGE-EXIT-INFOMANIAK.md`.
- `STORAGE_MIGRATE_CONFIRM` — must be exactly `yes` (with `--execute`) before `scripts/storage-migrate.ts` writes anything; otherwise it is a dry-run plan.

Storage names are exactly those in "File storage (Scaleway)" above (`SCALEWAY_DEFAULT_BUCKET`, `SCALEWAY_CLIENT_BUCKET`, `SCALEWAY_INTERNAL_BUCKET`); a variable named `SCALEWAY_BUCKET` is not read by any code. Without client-bucket credentials `/@handle/prekey-bundle.json` answers 503 `storage_unavailable` (no-store); a configured bucket without a published document answers 404 `not_available`.


## Build target

`bun run build` (`vite build`) uses only the standard TanStack Start, React, Tailwind and Nitro plugins and writes to `dist/`. No hosting provider is assumed.

- **Own server / container (default, `NITRO_PRESET` unset = `node-server`):** `bun run build`, then `bun run start` or `node dist/server/index.mjs`. Every npm package is bundled into `dist/server`, so `dist/` runs alone on Node 20.19+ or 22.12+ without `node_modules`. `PORT` (default 3000) and `HOST` set the listener; put TLS and the public domain on a reverse proxy and set `PUBLIC_ORIGIN` to that domain.
- **Vercel:** `bun run build:vercel` (release-env check, then `NITRO_PRESET=vercel`).
- **Other hosts:** `NITRO_PRESET=<preset> bun run build` for any Nitro preset.
- **Runtime secrets on the app server:** `DATABASE_URL` (rout_app login; TLS is always enforced), `CRON_SECRET`, plus the service keys listed above. `MIGRATION_URL` belongs only where the admin scripts run, never on the app server.
- **Order of a release:** apply reviewed migrations first (`bun scripts/migration-rollout.ts <file> --after=<previous> --apply` with `MIGRATION_URL`), check with `bun scripts/migration-history-check.ts`, `bun scripts/schema-snapshot.ts --check` and `bun scripts/security-definer-check.ts`, then deploy code whose `CODE_SCHEMA_LEVEL` does not exceed the live schema.

## IndexNow (added 2026-11-22)
- `INDEXNOW_KEY` — Vercel **Production** only. Must equal `INDEXNOW_PUBLIC_KEY` in `src/lib/indexnow/indexnow.ts`, which is also served at `https://rout.be/<key>.txt`. The key is public by protocol. Pings run only when this key matches, `PUBLIC_ORIGIN` is `https://rout.be` and `VERCEL_ENV` is `production` (or unset); preview, localhost and the admin host never ping. Rotating the key means changing the constant, the route file name and this variable together.
