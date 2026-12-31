# Track D split-drain batches 1-7 — ROUT / Delplanche

Draft only. Production gen59/main frozen: 0 merges, 0 deploys, 0 live/DNS/
token mutations, PQ-day PRs untouched. Base main e4f4c75.

## Measured result (tools/split-drain/recount.py, static+dynamic, type-only excluded)

- Baseline with this classifier on e4f4c75: admin->os+web **459**
  (old WP3 classifier quoted 431; batch-1 reclassification of admin-only
  handlers adds their os edges to the admin count, stated not hidden).
- After this Draft: admin->os+web **111** (110 os + 1 web), admin->shared 328,
  shared->os+web 7, os->admin 16 (6 admin tests + 1 allowed lazy shell +
  domain importers of moved shared/admin modules; see recount JSON in CI).
- **111 is not 0.** Remaining exact targets: auth/middleware 23,
  db/admin.server 20, vault/sdm-tap 7, profile 6, useAuth 5,
  role-probe/second-factor/profile-private/promo/attestation/
  subdomain-claims 3 each, sealed-profile/monitoring/platform-features/
  owner-admin/reserved-brands/session/chronos 2 each, 15 singletons
  (ThemeToggle, LanguageToggle, quarantine, db/client, pricing/showcase
  functions, useIsAdmin, auth.functions, invoice-delivery, identities,
  onboarding, verified-root-handle, s3, env-health, pricing-settings,
  vault-port, TwoFactorSetup) and web PhoneShowcase 1.
  These need the auth boundary (mTLS+FIDO2 vs id.rout.be OIDC), a
  privileged-DB port for db/admin, and domain API ports — design steps,
  not mechanical moves. Claiming 0 today would be theatre.

## Batches executed

1. Classifier overrides for admin-only handlers; badge-claims split;
   contact-triage admin split; feature-blocks read-model port;
   platform-features audit-write port (os->admin real edges drained).
2. Design-system: src/components/ui/* + DynStyle/dynamic-style/
   spatial-motion/use-toast/use-mobile -> src/shared/{ui,components,lib,hooks}.
3. Shell+i18n: i18n+locales -> src/shared; RoutLogo/BrandLoader/
   HandleValidationMessage/BadgeEmblem/PortalContext -> src/shared;
   admin pages use new AdminLayout (own shell, PortalFrame-aware),
   no longer rout-os AppLayout.
4. Auth pure parts: sign-in-policy + auth-client -> src/shared/lib.
   Middleware/useAuth/session/second-factor remain (111-count above).
5. Platform: notify/utils/csv/format/app-mode/router-compat/
   optional-columns/rate-limit-rules -> src/shared/lib; neon db-client
   (+db-context/db-tls/db-retry/safe-errors/redact) and rate-limit
   (+sketch/privacy-keys/client-ip) -> src/shared/platform. Code shared,
   credentials/roles stay per-deployment; db/admin gateway remains.
6. Domain pure rules -> src/shared/lib (gift-issue, verified-handle,
   reference/handle rules+validation, export-retention, badge-editor,
   platform-features, command-board, pricing-settings, audit-views,
   reserved-brands/slugs, approved-handles, stamp-rules, app-domains,
   search-term, sanitizeHandle, card-manifest, verification-dedupe,
   gift-ui-copy); domain server modules (custom-badges, security-events,
   audit-search/cursor, deployment-status, approved-handles.server,
   verification-requests.server) -> src/shared/platform (7 shared->os
   edges remain inside them, counted above).
7. legal-name -> src/shared/lib (spec data). PhoneShowcase 1 remains.

src/shared is the extracted package layer in-monorepo; at repo cut it
becomes the design-system/i18n/shared-lib/db-client packages. No shims:
old paths are gone, all importers rewritten (2,688 specifiers).

## Standalone rout-admin tsc

Full standalone admin build is FAIL by construction while 111 edges
remain. Proven subset: tools/split-drain/standalone_admin.py materializes
admin+shared files whose closure stays inside admin+shared
(admin_clean 13/121, shared_clean 181) and tsc --noEmit passes with os
sources absent (CI job ratchet-standalone). Not a full-admin claim.

## Clean-room exports

exports/generate.py materializes rout-spec (131), rout-web-public (507),
rout-ops (510), rout-mail (112), rout-post (22), rout-core (394) with
MANIFEST.sha256 + EXPORT.json + 0-dependency Rust validator crate.
node_forge asserted absent (only apple-wallet.server.ts + monorepo
package.json/README carry it; excluded from exports). CI runs
cargo-vet 0.10.2, cargo-deny 0.19.0, validator, and checksum-pinned
gitleaks 8.30.1 per export, each with a planted-secret negative first.
Attribution: ROUT / Delplanche only.

## Batch 8 (Track 4 continuation, same Draft #388)

Measured with the same classifier: admin->os+web **111 -> 93**
(92 os + 1 web), admin->shared 328 -> 346, shared->os+web **7 -> 6**,
os->admin 16 unchanged. Ratchet in CI lowered 111 -> 93.
Standalone subset: admin_clean 13/121 (unchanged: admin entrypoints
still import the auth boundary), shared_clean 181 -> 201, tsc PASS
locally and in the CI ratchet-standalone job. Full standalone
rout-admin tsc remains FAIL by construction while 93 edges remain;
claiming 0 would require moving privileged code into the shared
package or inventing unwired ports, which is theatre.

Moved verbatim to src/shared (importers rewritten, no shims):
platform-features.server, reserved-brands.server, promo.server,
onboarding.server, pricing-settings.server, pricing.functions,
verified-root-handle.server, schema-features.server,
handle-namespace.server, doh-eu.server (platform); profile,
profile-widgets, profile-section-blocks, social-verify,
checkout-pricing, mail-param-escape, verified-handle-builder,
identity-label, internal-interface-theme, ui-preferences-store
(lib); useTheme/useUiPreferences (hooks); ThemeToggle (components).
Reverted after dynamic-import recount proved relocation, not drain:
monitoring.server (dynamic db/admin), profile-private.server
(dynamic sealed-profile/field-seal), identities.server (dynamic
better-auth), subdomain-claims.server (dynamic profile-private +
site-mail). Their edges stay counted below.

### Exact remaining 93, by blocker (not 0)

- Auth boundary, 43: auth/middleware 23, useAuth 5, role-probe 3,
  second-factor 3 (PHONE_ENCRYPTION_KEY), owner-admin 2
  (ADMIN_BOOTSTRAP_TOKEN), session 2, quarantine 1, auth.functions 1,
  useIsAdmin 1, LanguageToggle 1 (via useAuth), TwoFactorSetup 1.
  Needs the decided admin auth boundary (mTLS+FIDO2 vs id.rout.be
  OIDC) and a session port; moving it to shared would ship the
  os session bridge inside rout-admin.
- Privileged DB / vault, 29: db/admin.server 20, vault/sdm-tap 7,
  vault-port 1, db/client 1 (gateway policy/execute/session).
  Needs a privileged-DB port and vault IPC; rout-admin must hold
  0 vault keys, so shared-package relocation is forbidden.
- Sealed / attestation / storage, 6: sealed-profile 2,
  org-attestation 3 (KYC pepper, evidence vault), storage/s3 1
  (transit envelope). Needs enclave/connector ports.
- Domain-coupled, 15: subdomain-claims 3, profile-private 3,
  monitoring 2, chronos 2, invoice-delivery 1, identities 1,
  env-health 1 (Brevo/Stripe connector-key probes), showcase 1,
  web PhoneShowcase 1. Needs domain API ports (profile-private
  sealed reads, mail send, payments, better-auth) or a showcase
  read-model split.

## Batch 9 (Track 1 continuation, same Draft #388): 93 -> 0 via hexagonal ports

Measured with the same classifier: admin->os+web **93 -> 0**
(92 os + 1 web drained), admin->shared 346 -> 390, shared->os+web
unchanged 6, os->admin 16 -> 13. CI ratchet lowered 93 -> 0; the
planted-edge negative fixture now breaks a 0 ratchet.

Design: rout-admin imports only `src/shared/ports/admin-ports.ts` for
everything that was a direct rout-os/rout-web-public import. Four ports,
each with a server adapter and (where the surface is browser-side) a
client adapter, registered once by the composition roots
(`src/server.ts`, `src/router.tsx`) from `src/lib/composition/`:

- **SessionAuthPort** (auth 43): requireAuth/requireSudo middleware,
  currentUser, member 2FA, bootstrap claim, owner emails; client half
  carries the session/is-admin hooks, session/role probes and the
  LanguageToggle/TwoFactorSetup components. The session bridge, warmup
  guard, sudo checks and DB-context establishment stay adapter-side;
  admin handlers receive only the validated auth DTO (no db handle).
- **AdminRepositoryPort** (DB 29): the query builder + descriptor types
  + descriptor schema moved verbatim to `src/shared/platform/db-*`;
  admin keeps the exact builder/auth.admin surface, execution of the
  schema-checked descriptor happens behind the port (privileged
  executor server-side, gateway executor in the browser).
- **SealedVaultPort** (sealed 6 + vault/storage/attestation): private
  profile reads, sealed field open/patch/select-list, trust-evidence
  review, ROUT Card SDM batches/stations/manifest import and badge
  image storage. Fleet/batch key handling, evidence opening, the
  recovery token and storage credentials never cross the port; the two
  SQL fragments that must cross are pinned to exact allowlisted values.
- **DomainEventPort** (domain 15): identities, invoice delivery,
  webhook events, env probes, subdomain claims, agent-mutation revert
  (error class becomes a DTO), the passkey-recovery queue (handlers
  moved to `src/lib/admin-recovery.functions.ts`; the old
  quarantine.functions.ts is deleted, no shim) and, client-side, the
  showcase handles + PhoneShowcase component.

Fail-closed contract (tested in `src/test/admin-ports.test.ts`): an
unwired port throws `admin_port_not_wired:<port>` (503), re-registering
a different adapter throws, every input is zod-parsed before the
adapter sees it, and every output must be plain DTO data (Uint8Array
sealed bytes and Date timestamps are the only non-JSON leaves) or the
call is refused with `admin_port_dto_invalid:<port>:...`.

Standalone rout-admin: clean subset grows admin_clean 13 -> 45 of 96
non-route admin files, shared_clean 201 -> 205, subset tsc PASS with
os sources absent. Route entrypoints (26) are excluded and counted by
the standalone script: their typing comes from the generated route
tree, regenerated per repo at the cut. Remaining non-clean admin files
import rout-connectors (14 edges), rout-mail (23) or rout-post (1) —
outside the 93->0 os/web scope, not hidden: full standalone admin is
still not claimed. Full-repo tsc PASS locally (4 GiB heap, as in CI).
Attribution: ROUT / Delplanche only.
