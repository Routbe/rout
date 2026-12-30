# WP3 Split Playbook — REPORT — ROUT / Delplanche

Verdict: **PASS** (playbook scope). Production gen59 frozen; 0 deploys/merges/
tokens/revokes/paid/DNS/live; Routbe/rout main and PRs #339,#343,#345–#354
untouched; writes only in `~/workspace/rout-48h-20261229/wp3-split/`.

## Provenance
- Source: existing local clone `~/workspace/track6-web-public-20261229/repo`,
  READ-ONLY (git status clean after run), commit
  `e4f4c7549e90b3401235ecc25a6b4047540c3d47`, 2026-12-27 15:53 +0100 (#344).
- Stale vs Golf 3–5 draft heads by design (those PRs are off-limits);
  Golf 5 numbers reconciled, not reproduced (see PLAYBOOK §2).

## Exact counts (4917 tracked files, 0 unknown)
rout-os 2676 · rout-web-public 585 · rout-ops 509 · rout-tcb 394 ·
rout-connectors 330 · rout-spec 130 · rout-admin 126 · rout-mail 112 ·
delete-review 33 · rout-post 22. Sum = 4917 ✓.
Deterministic first-match rules (19 rule ids) + 15 explicit overrides with
reasons in `classifier.py`; per-file `inventory.csv` + `inventory.json`;
`summary.json` machine-readable. ADR-000 core/desktop/ios/android folded
into rout-tcb (`core_candidate=true`) — bucketing limit, stated.

## Import edges (measured this commit, `edges.json`)
admin→os+web-public **326** (70 distinct os files; 138 = components/ui) ·
os+web-public→admin **7** = 1 production (`badge-claims.server.ts →
admin-assert.server.ts`, the shared→admin 1 class) + 6 admin test files ·
web-public→admin **0** · tcb→admin **0** · admin→tcb **0**.
Golf 5 admin→public 181 uses #349 zone definitions on a later head;
326−138(ui)=188 — close, not the same metric. Drain plan: 8 batches in
PLAYBOOK §3 (design-system package → shell → i18n → auth boundary →
platform services → domain leftovers → shared→admin 1 → ratchet gate).

## Harness & tests — PASS
`./run_tests.sh` → **13/13 tests OK** (`test-results.txt`): classification
invariants (0 unknown, no double ownership, 24 fixture cases), SSRF
reference validator (`harness/url_validator.py`, playbook only) against
127.0.0.1, [::1], localhost, encoded loopbacks, RFC1918, CGNAT, fc00::/7,
fe80::/10, 169.254.169.254, [fd00:ec2::254], DNS→private, mixed DNS
answers, rebinding re-resolution, scheme/port/credential tricks + positive
global v4/v6. Negative cases included throughout.

## dev.rout.be + DB map
Origin isolation (own origin, __Host- Strict, OIDC+PKCE+DPoP, 0 vault/admin)
and expand-and-contract role map (rout_owner/os/admin/connectors/mail/post/
backup, NOBYPASSRLS, FORCE RLS, table-class matrix, E1→E2→E3→C1 with
rollback gates, admin 0 vault keys) in PLAYBOOK §5 + draft `db/roles.sql`
(never applied).

## BLOCKED / honest limits
- **BLOCKED (by freeze, correctly)**: standalone admin build proof,
  per-table DB mapping from live schema, any repo cut — all need post-freeze GO.
- Inventory ≠ build proof. Path/name classifier can misclassify content;
  overrides are the correction path. Edge resolver: 10 unresolved specifiers
  counted; dynamic imports not resolved. SSRF validator is a reference,
  not production egress (needs connect-time pinning + nftables in prod).

## Files
PLAYBOOK.md · REPORT.md · classifier.py · inventory.csv · inventory.json ·
summary.json · edges.json · harness/{edges.py,url_validator.py,test_wp3.py,
fixtures/cases.json} · db/roles.sql · run_tests.sh · test-results.txt
Attribution: ROUT / Delplanche only.
