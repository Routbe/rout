# Blok B track 4 — first safe split-drain step — ROUT / Delplanche

Production gen59 frozen. Draft only: 0 merges, 0 deploys, 0 live/DNS/token
mutations. PQ-day PRs #339, #343, #345–#354 untouched. Source tree:
Routbe/rout `main` at `e4f4c7549e90b3401235ecc25a6b4047540c3d47`
(2026-12-27, #344), the same tree as the 48h WP3 playbook
(`~/workspace/rout-48h-20261229/wp3-split/`, 4,917 files classified) and
Draft #364's WP3 shadow proof (separation PASS, standalone build FAIL).

## 1. Corrected baseline (dynamic imports counted)

WP3 `edges.py` regex missed `import("...")` dynamic edges. Recount with
`tools/recount_edges.py` (static + dynamic, type-only excluded, same
4,917-file inventory) at e4f4c75:

| edge | WP3 static | recount incl. dynamic |
|---|---:|---:|
| admin → os+web-public | 326 | **432** (430 os + 2 web) |
| os+web-public → admin | 7 | **30** (30 os + 0 web) |
| admin → tcb / tcb → admin | 0 / 0 | 0 / 0 |

Do not quote 326/7 as the ratchet baseline; 432/30 is. Golf 5
admin→public 181 (#349 zones, later head) remains a different metric.

os→admin 30 decomposes exactly (full line list in `edges-before.json`):

- **19 classifier mis-buckets**: admin-only handler files the path rules
  bucketed rout-os — `auth/quarantine.functions.ts` (3),
  `env-health.functions.ts` (1), `oauth/console-admin.functions.ts` (2),
  `verification-requests.functions.ts` (6), `wallet/card-admin.functions.ts`
  (7). The repo's own `admin-import-boundary.test.ts` already treats these
  as admin-only. Fix = classifier overrides at next inventory run; no code
  move. After re-bucketing these edges are admin→admin.
- **6 admin test files** (`src/test/admin-*.test.ts`): tests follow the
  admin code at cut; no production edge.
- **1 allowed lazy shell**: `src/routes/__root.tsx:53 ->
  AdminAppShell.tsx`, stubbed out of public builds, bundle-leak gated.
- **4 real shared edges**: `badge-claims.server.ts:3 -> admin-assert`
  (writeAudit), `contact-triage.server.ts:6 -> admin-access`
  (assertAdminPermission), `platform-features.server.ts:62 ->
  admin-assert` (writeAudit), `studio-profile.server.ts:183 ->
  admin-access` (isFeatureBlocked).

## 2. Drain batch 0 — executed in this Draft (the first safe step)

Smallest real edge first, zero behaviour change, SQL verbatim:

- New `src/lib/badge-claims-admin.server.ts` (rout-admin by the WP3
  `*-admin.` rule): `createClaimLink`, `listClaimLinks`,
  `revokeClaimLink`, `newToken` moved verbatim; imports `writeAudit`
  admin→admin.
- `src/lib/badge-claims.server.ts` (rout-os) keeps only public
  `previewClaim` / `redeemClaim` / `ClaimResult`; the
  `./admin-assert.server` import is gone.
- `src/lib/badge-claims-admin.functions.ts`: 3 dynamic imports repointed
  `./badge-claims.server` → `./badge-claims-admin.server` (lines 21/30/39).
  Admin guard (`assertAdminRole` before every handler) unchanged.

Measured after (`edges-after.json`): os→admin **30 → 29**,
admin→os+web-public **432 → 430** (−3 admin→os dynamic edges, +1 new
admin file importing `@/lib/neon`; net −2, stated not rounded).
Remaining real os→admin edges: exactly the 3 lines
`contact-triage.server.ts:6`, `platform-features.server.ts:62`,
`studio-profile.server.ts:183` (plus 19 mis-buckets, 6 tests, 1 allowed
shell above).

Local proof (isolated clone, `bun install --ignore-scripts`, 851 pkgs):
`vitest run admin-import-boundary + stamp-rules + server-fn-auth-guard`
= **10/10 PASS**. Full `tsc --noEmit` result in REPORT.md.
Negative property: `grep admin-assert src/lib/badge-claims.server.ts`
= 0 hits; public claim route's import closure no longer reaches admin code
through this module.

Why this first: it is the only real os→admin edge removable by pure file
split with no new shared abstraction, no auth change, no DB change. The
other 3 need a designed port (batch 1), and admin→os needs packages
(batch 2+); inventing those inside batch 0 would be theatre.

## 3. Remaining drain batches (each own Draft PR, ratchet never rises)

Ratchet = recount script in CI; a batch merges only on separate owner GO
after the freeze lifts, with a failing negative fixture first
(import-wall violation must fail the gate).

1. **Shared-port batch (os→admin 3 real → 0)**: define append-only
   audit-write + feature-block *ports* in rout-spec (DTOs only, 0 code)
   with the implementation injected by the host app; os code calls the
   port, never admin modules. `contact-triage` is staff-only: re-bucket
   rout-admin instead of porting. Classifier overrides for the 19
   mis-buckets land in the same inventory regeneration.
2. **Design-system package (admin→os −138)**: `src/components/ui/*`
   (button 45, input 32, label 20, dialog 12, textarea 12, switch 7,
   badge 4, checkbox 2, …) → versioned internal package, signed tag +
   SHA-256 pin per ADR-000 cross-repo rule. Negative test: admin tree
   builds with os sources absent.
3. **Shell + i18n (−24 −23)**: `AppLayout.tsx` (22) + PortalContext (2) →
   admin own shell; `lib/i18n.tsx` (23) → per-repo locale bundles.
4. **Auth boundary (−19 −5, security-critical)**: `auth/middleware.ts`
   (19) + `hooks/useAuth` (5) → admin verifies mTLS+FIDO2 session against
   id.rout.be OIDC (PKCE+DPoP) + local role check; admin must not import
   os auth. Until this lands admin is not separable — say so plainly.
5. **Platform services**: `neon.ts` (20) + `db/admin.server.ts` (20) →
   own DB client, `rout_admin` role, 0 vault keys (WP3 §5 expand-and-
   contract E1→E2→E3→C1); `notify.ts` (17) → mail/post IPC;
   `rate-limit.server.ts` (11), `utils/csv/format` (17) → shared package;
   `app-mode.ts` (6) dies with APP_MODE-B entrypoint split.
6. **Domain leftovers (~60)**: custom-badges (8), profile (6),
   gift-issue-rules (4), security-events (4), audit-search (4),
   verified-handle/reference-parser/handle-rules (9), role-probe (3),
   second-factor/sign-in-policy (6), promo/subdomain-claims (6),
   db/search-term (3), export-retention (2), … each: move to admin,
   become signed mTLS os API call, or rout-spec DTO. No direct import
   survives.
7. **admin→web-public 2 → 0**: `ShowcaseAdminPanel -> PhoneShowcase`
   (move showcase data behind spec DTO or drop from admin),
   `admin-access.server -> legal-name.ts` (legal-name is spec data).
8. **Gate**: shadow extraction (Draft #364 harness) green with admin
   building standalone, os→admin = 0, admin→os+web = 0, then repo cut in
   ADR-000 order. Standalone build is FAIL today (#364: admin tsc 548
   errors, 471 internal cross-tree TS2307) — that is the measured state,
   not a defect of this batch.

## 4. Honest limits

Counts are exact for e4f4c75 with the WP3 inventory; Golf 3–5 draft heads
are off-limits and not measured here. Recount resolver still misses
variable dynamic imports and re-export barrels are counted as written;
10 unresolved internal specifiers (css/raw/worker) listed in
`edges-before.json`. Batch 0 proves one edge class drained with tests
green; it does not prove standalone admin build, and nothing here is
merged or live. Attribution: ROUT / Delplanche only.
