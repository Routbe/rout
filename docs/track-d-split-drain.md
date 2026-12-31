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
