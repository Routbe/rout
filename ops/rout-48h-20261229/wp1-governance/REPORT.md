# WP1 report - repo governance as code

Date: 2026-12-29. Attribution: ROUT / Delplanche.
Boundary respected: production gen59 frozen; 0 deploys/merges/tokens/revokes/
paid provisioning/DNS/live mutations; Routbe/rout main and PRs
#339,#343,#345-#354 untouched; 0 GitHub repos created; writes only inside
`~/workspace/rout-48h-20261229/wp1-governance/`.

## Verdict

- PASS: policy, validator, drift audit, fixtures, tests, templates,
  bootstrap/apply docs, scorecard generation.
- BLOCKED (honest, not PASS): `tofu validate`/`tofu fmt` (no tofu/terraform
  binary on this machine), gitleaks binary scan (not installed; fallback
  secret-pattern grep = 0 hits), GitHub provider schema verification for
  validity-check/non-provider-pattern/private-vulnerability-reporting.
- FAIL: none in the bundle. Live Routbe/rout has real gaps vs target policy
  (below) - expected, it is not one of the 13 and was not modified.

## Live read-only findings (2026-12-29)

Method: GitHub connector doc read first; MCP `search_repositories`
org:Routbe; authenticated `GET /repos/Routbe/<name>` per repo via the
registered custom.github-pat helper; `tools/probe_rout_rulesets.py` GET
repo/rulesets/branch-protection. No writes.

- All 13 ADR-000 repos absent: rout-spec, rout-tcb, rout-core, rout-os,
  rout-admin, rout-connectors, rout-mail, rout-post, rout-web-public,
  rout-desktop, rout-ios, rout-android, rout-ops each returned HTTP 404
  (authenticated) and 0 search results. Correct pre-cut state.
- Public repos in org Routbe per search (3): Routbe/rout (public),
  Routbe/VION (public), and **Routbe/rout-route-planner (public, created
  2026-12-29T00:10:35Z, updated 2026-12-29T01:09:56Z)**. The last one is
  outside the ADR-000 13 and appeared today; flagged for the owner, not
  touched by WP1.
- Routbe/rout rulesets (2, both active, both 0 bypass actors):
  - `protect-main` (id 29287161, branch, include `~DEFAULT_BRANCH`):
    deletion, non_fast_forward, required_linear_history,
    required_signatures, pull_request (squash only, dismiss stale=true,
    thread resolution=true, **code-owner review=false, last-push
    approval=false, approving count=0**), required_status_checks strict
    with 8 contexts (Type check, Tests, Build, Dependency review,
    rout-opaque, verify, tlc, rout-zk), code_scanning CodeQL
    (errors / high_or_higher).
  - `protect-releases` (id 29289582, tag, include `refs/tags/v*`):
    deletion + non_fast_forward only. **No required_signatures, no update
    rule** - release tags are not signature-enforced today.
  - Legacy branch protection: none (404 "Branch not protected"); rulesets
    are the only mechanism, which is the right direction.
- Routbe/rout settings: public, default main, wiki off, discussions off,
  **projects on**, issues on, squash+**merge+rebase all allowed**,
  **delete_branch_on_merge=false**, secret scanning enabled, push
  protection enabled, **validity checks disabled, non-provider patterns
  disabled, Dependabot security updates disabled**.
- Drift audit of that live snapshot against the rout-core policy shape
  (reference only): 32 findings = 19 DRIFT + 13 UNVERIFIED. 7 DRIFT are
  required-check context names (policy names governance/gitleaks/scorecard/
  licence/codeql/cargo-vet/tests vs live Type check/Tests/...); the rest are
  the bold gaps above. UNVERIFIED = fields not probed (Actions permissions,
  files, dependabot alerts, private vulnerability reporting, merge-message
  settings); never counted as PASS. Fixture:
  `tests/fixtures/rout-live-20261229.json`, asserted in tests incl. that
  live strengths (0 bypass, signed, linear, push protection) are NOT flagged.

## Bundle contents (28 files incl. this report)

Policy (`policy/repos.json` single source of truth + generated
`repos.yaml` + `schema.json`), OpenTofu module (`tofu/`, 6 files, reads the
policy JSON, fail-closed `apply_enabled=false`/`repos_to_cut=[]`),
validator, drift-audit CLI (offline/self-test/read-only GitHub API, token
env-only, GET-only allowlist), artifact generator, live probe, tests +
3 fixtures, templates (CODEOWNERS, SECURITY.md, dependabot cooldown,
governance workflow, licence sources), bootstrap + apply-checklist docs,
generated scorecard + per-cut template, README.

Policy coverage per task: all 13 repos with licence + visibility
recommendation + rationale; main and v* tag rulesets (no force/delete/
bypass, linear, signed commits/tags, dismiss-stale/last-push/codeowners/
conversation resolution, strict checks, squash-only); Actions read-only,
cannot approve PRs, selected actions, SHA pinning, persist-credentials
false, harden-runner first step egress-block, environment OIDC only, no
long-lived keys; secret scanning + push protection + validity +
non-provider patterns; CodeQL, gitleaks, Dependabot cooldown 7d/14d-major,
cargo-vet (Rust), Scorecard; wiki/projects/discussions off, auto-delete
branches, CODEOWNERS/SECURITY.md/LICENSE required files.

## Test results (exact)

- `python3 tools/validate_policy.py` -> PASS, 13 repos, 0 violations.
- `python3 tools/generate_artifacts.py` -> generated YAML + 2 fixtures +
  scorecard.
- `python3 tools/drift_audit.py --self-test` -> SELF-TEST PASS
  (compliant 0 findings; drifted 9 DRIFT from 8 named mutations).
- `python3 tools/drift_audit.py --offline` -> exit 0, 0 findings.
- Drifted fixture audit -> exit 1, exactly the 9 expected DRIFT lines.
- `python3 -m unittest discover -s tests` -> **33 tests, OK**, incl.
  **26 negative policy mutations** each proven to fail validation
  (bypass actors main+tag, signatures off, force allowed, 0 reviews,
  codeowner/last-push/stale off, non-strict checks, Actions write/approve,
  unpinned actions, persist-credentials, push-protection/validity off,
  cooldown 0, wiki on, create_repos_now, extra/missing/renamed repo,
  bad/changed licence, admin public, Rust without cargo-vet, no gitleaks),
  compliant/drifted/NOT_CREATED/UNVERIFIED drift semantics, and the live
  Routbe/rout snapshot gap/strength assertions.
- JSON parse: 5/5 files OK. YAML parse (PyYAML): repos.yaml +
  dependabot.yml OK. `compileall` tools+tests OK.
- Secret-pattern grep over bundle: 0 hits. Gitleaks binary: BLOCKED
  (not installed). OpenTofu validate/fmt: BLOCKED (binary absent); HCL
  written against integrations/github ~> 6.0 resource shapes, brace balance
  checked per file (6/6 balanced) - that is not a substitute for
  `tofu validate`, which is a checklist gate in the apply window.

## Honest gaps / owner decisions

1. Licences: only rout-spec CC0-1.0 and rout-core MPL-2.0 are settled
   (ADR-000). The other 11 are recommendations pending owner decision
   (AGPL-3.0-only for os/admin/mail/post, MPL-2.0 for
   tcb/connectors/desktop/ios/android/ops, CC0-1.0 web-public).
2. Solo-owner deadlock: target policy (approving >= 1 + code-owner +
   last-push, 0 bypass) blocks solo merges by design. Needs a second
   trusted reviewer or an explicit time-boxed phasing decision before apply.
   Never solve with a bypass actor.
3. CODEOWNERS team handle `@Routbe/owners` is a placeholder; real Forgejo/
   GitHub team must exist at bootstrap.
4. Workflow action SHAs are all-zero placeholders, replaced with real pins
   at bootstrap; the governance check fails tag pins.
5. Provider gaps: validity checks, non-provider patterns, private
   vulnerability reporting are in policy + drift audit; OpenTofu exposure
   must be verified against the provider schema in the apply window,
   API/UI fallback with evidence until then.
6. Forgejo canonical instance itself is out of WP1 scope; bootstrap doc
   assumes it exists at cut time. Mirror credential scoping is specified,
   not implemented.
7. Compliant fixture is generated from policy (tautology risk named);
   teeth come from the 26 negative mutations, the drifted fixture, and the
   real live snapshot fixture.
8. Routbe/rout-route-planner (public, created today) needs an owner call:
   keep, privatize, or archive. WP1 did not touch it.
