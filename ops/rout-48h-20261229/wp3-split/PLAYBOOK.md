# WP3 Split Playbook — ROUT / Delplanche

Production gen59 frozen. This is a playbook + shadow harness only:
0 deploys/merges/tokens/revokes/DNS/live, no repo created, nothing applied.

## 1. Source & inventory
- Source clone (READ-ONLY, unmodified): `~/workspace/track6-web-public-20261229/repo`
- Commit: `e4f4c7549e90b3401235ecc25a6b4047540c3d47` (2026-12-27 15:53 +0100, #344 squash on main)
- Caveat: this is main at 27 Dec, NOT the Golf 5 #349 draft head. Counts below are
  exact for this commit; Golf 5 numbers (admin→public 181, shared→admin 1,
  tcb→admin 0, admin→tcb 0, public→admin 0) come from #349's zone definitions
  on a later draft head and are reconciled in §3, not reproduced 1:1.
- `classifier.py`: deterministic first-match rules + 15 explicit overrides
  (`OVERRIDES` dict, each with reason). Output `inventory.csv` / `inventory.json`
  (path, target, rule, reason, core_candidate) + `summary.json`. 0 unknown.
- Buckets = the 10 WP3 targets. ADR-000's rout-core/-desktop/-ios/-android are
  folded into rout-tcb with `core_candidate=true` (394 files) — a bucketing
  limit of this WP, not an architecture decision.

| target | files |
|---|---:|
| rout-os | 2676 |
| rout-web-public | 585 |
| rout-ops | 509 |
| rout-tcb | 394 |
| rout-connectors | 330 |
| rout-spec | 130 |
| rout-admin | 126 |
| rout-mail | 112 |
| delete-review | 33 |
| rout-post | 22 |
| **total** | **4917** |

delete-review = db-pending 24 + generated/archived 5 + overrides 4
(routeTree.gen, db-types.gen, 2× bun.lock) + … see inventory rule column.
Nothing in delete-review is deleted by this playbook; owner review per file.

## 2. Import-edge matrix (measured, this commit)
`harness/edges.py`: resolves `@/`→`src/` + relative imports, extensions/index.
10 unresolved import specifiers (8 distinct: css/json/generated) counted, not dropped.
Full matrix + examples in `edges.json`. Key edges:

| edge | measured here | Golf 5 (#349) |
|---|---:|---:|
| admin → os+web-public | 326 (324 os + 2 web) | admin→public 181 |
| os+web-public → admin | 7 (7 os + 0 web) | public→admin 0, shared→admin 1 |
| tcb → admin | 0 | 0 |
| admin → tcb | 0 | 0 |

Reconciliation (honest, not forced):
- os→admin 7 = **1 production edge** `src/lib/badge-claims.server.ts →
  src/lib/admin-assert.server.ts` (= the shared→admin 1 class) + 6 test files
  under `src/test/admin-*.test.ts` (tests follow the admin code they test;
  reclassify with admin at cut, edge disappears). web-public→admin = 0 ✓.
- admin→os 324 vs Golf5 181: zone definition differs. 138 of our 324 are
  `src/components/ui/*` (shared design system). 326−138 = 188, close to 181
  on a different head with APP_MODE-B splits already applied there. Do not
  quote 181 and 326 as the same metric.

## 3. Drain plan (admin→public/os 326 → 0; shared→admin 1 → 0)
70 distinct os files are imported by admin. Batches, each its own Draft PR,
ratchet count in CI (never rises), merge only on separate GO after freeze lifts:

1. **Design-system extraction (138 edges)**: `src/components/ui/*` (button 45,
   input 32, label 20, dialog 12, textarea 12, switch 7, badge 4, checkbox 2…)
   → versioned internal package (rout-spec-pinned, signed tag + SHA-256 per
   ADR-000 cross-repo rule) consumed by os/admin/web-public. Kills the largest
   class without duplicating components. Negative test: admin build with os
   source absent must still compile.
2. **Shell/layout (24)**: `components/layout/AppLayout.tsx` (22) +
   PortalContext (2) → admin gets own shell (AdminAppShell exists); shared
   primitives only via package from batch 1.
3. **i18n (23)**: `lib/i18n.tsx` → split locale bundles per repo; admin carries
   only admin namespaces. No runtime import from os.
4. **Auth boundary (21)**: `lib/auth/middleware.ts` (19) + hooks/useAuth (5) →
   admin must NOT import os auth. Replace with mTLS+FIDO2 admin session
   verification against id.rout.be OIDC (PKCE+DPoP) + local admin role check.
   This is the security-critical batch: until it lands, admin is not separable.
5. **Platform services (17+12+8+…)**: notify.ts (17) → mail/post IPC;
   neon.ts (12) → own DB client with `rout_admin` role (§5); utils/csv/format
   (19) → design-system/shared package or local copy with provenance.
6. **Domain leftovers (~30)**: profile.ts (5), verified-handle, gift-issue-rules,
   role-probe, db/search-term, export-retention, reference-parser… each either
   moves to admin (admin-only logic), becomes an os API call (mTLS, signed),
   or a spec-defined DTO in rout-spec. No direct import survives.
7. **shared→admin 1**: extract `admin-assert` predicate into rout-spec DTO +
   os-side guard; badge-claims must not import admin code. Test files
   (6 edges) reclassify to rout-admin with the code they test.
8. **Gate**: shadow extraction (§4) green with admin set building standalone,
   edge ratchet admin→os = 0, os→admin = 0, then — and only then — repo cut
   in ADR-000 order (spec/tcb/ops → admin/connectors → web-public/mail/post → core…).

Sequencing rule: slot-code and install never in the same generation;
each batch CI-green + negative test first (import-wall violation fixture must fail).

## 4. Shadow-extraction harness
`harness/test_wp3.py` (13 tests, stdlib unittest, no deps) + `fixtures/cases.json`
(24 classification cases) + `run_tests.sh`. Proves: 0 unknown, counts sum to
4917, no duplicate ownership, all targets in the 10-bucket set, fixture
classification exact, SSRF validator behaviour (§6). It does NOT prove any
extracted repo builds — inventory ≠ build proof. Next proof step (post-GO):
materialise admin set into a temp tree, `bun install && bun run build` with
os sources absent; that is deliberately not claimed here.

## 5. dev.rout.be origin + DB-role design; expand-and-contract map
Origin: `dev.rout.be` = developer console pillar, isolated like app.routmail/
app.routpost: own origin, `__Host-` cookies SameSite=Strict, OIDC+PKCE+DPoP
against id.rout.be, 0 vault keys, 0 admin capability, CSP strict, no shared
session cookie with rout.be/id/app/admin. DB: connects as `rout_connectors`
(dev apps/API keys/webhook config are connector-broker domain) or a future
`rout_dev` split from it — never `rout_os`, never `rout_admin`. SSRF surface
(webhook targets, avatar/import URLs) goes through connector egress validator (§6).

Roles (draft DDL in `db/roles.sql`, never applied): `rout_owner` (NOLOGIN,
owns objects, migrations only), `rout_os`, `rout_admin`, `rout_connectors`,
`rout_mail`, `rout_post`, `rout_backup` — all LOGIN (except owner),
**NOBYPASSRLS**, **FORCE RLS** on every table, no role-membership inheritance
between runtimes, PUBLIC revoked. Cross-service data via API/IPC only.

Table-class ownership matrix (owner always rout_owner; ✓ = grant+policy):

| table class | os | admin | connectors | mail | post | backup |
|---|---|---|---|---|---|---|
| identity/auth/passkey/session | ✓ | – | – | – | – | read |
| vault/KEK/pepper/signing keys | ✓ (key-broker only) | **– (0 vault keys)** | – | – | – | read* |
| profile/hub/booking/wallet | ✓ | read-via-API | – | – | – | read |
| admin/audit/moderation | append-only | ✓ | – | – | – | read |
| connector tokens/webhooks/dev apps | – | read-via-API | ✓ | – | – | read |
| mail aliases/forwarding/queue | – | – | – | ✓ | – | read |
| subscribers/campaigns/opt-in | – | – | – | – | ✓ | read |
| audit chain/checkpoints | append | read | append | append | append | read |

*backup read of key tables only as ciphertext; plaintext keys never in DB.
Negative tests required per phase: connect as rout_admin, SELECT vault table
→ permission denied; rout_connectors SELECT session table → denied;
rout_backup UPDATE anything → denied; RLS tenant predicate bypass attempt → 0 rows.

Expand-and-contract sequence (each phase own GO, backup A+C proven first):
E1 create roles, grant nothing → E2 ownership+FORCE RLS+policies per class,
dual-run with legacy `rout_app` read-only → E3 cut runtimes one by one
(connectors → mail → post → admin → os) with connection-string rollback →
C1 revoke/drop `rout_app`, remove shared-secret fallback, rotate per-role
credentials via Key-Broker (0 agent RAM). Rollback E1–E3 = config only;
C1 is the point of no return and needs its own explicit GO.

## 6. SSRF red-team (reference validator, playbook only)
`harness/url_validator.py`: fail-closed https-only, no URL credentials,
port allowlist {443}, internal-suffix deny, encoded-IPv4 deny
(decimal/hex/octal/short forms), IP-literal check incl. IPv4-mapped/6to4/
Teredo unwrap, DNS via injected resolver with **every** answer checked
(mixed public+private answer rejects), empty DNS rejects, `revalidate()`
for rebinding/redirect hops. Caller contract: pin validated IP, Host/SNI =
hostname, revalidate every redirect, cap redirects/body/time.
Executable cases in `test_wp3.py::SSRF` (8 tests): 127.0.0.1, [::1],
localhost, encoded loopbacks, RFC1918 (10/8, 172.16/12, 192.168/16),
CGNAT 100.64/10, fc00::/7 ULA, fe80::/10, 169.254.169.254 metadata,
[fd00:ec2::254], DNS→private, mixed answers, rebinding second resolution,
scheme/port/credential tricks, plus positive global v4/v6 cases.
Limit: reference implementation for the playbook; production egress must
add resolver pinning at connect time, TLS verification against hostname,
and egress nftables deny as defence-in-depth. Not wired into production.

## 7. Honest limits
Inventory ≠ build proof; classifier is path/name-based (content-level
misclassification possible, overrides are the correction mechanism);
edge resolver misses dynamic import() with variables, re-export barrels
counted as written, 10 unresolved specifiers; source commit predates
Golf 3–5 draft heads; DB matrix is table-class level (per-table mapping
needs live schema dump, not done under freeze); SSRF validator unproven
against a real resolver/network. Attribution: ROUT / Delplanche only.
