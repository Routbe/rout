# Per-repo governance scorecard (generated from policy/repos.json)

Attribution: ROUT / Delplanche. Canonical: Forgejo. GitHub: signed read-only mirror.
Regenerate: `python3 tools/generate_artifacts.py`. Do not edit by hand.

| Repo | Tier | Licence | Licence status | Visibility (recommendation) | Required checks | Environments | Score /10 |
|---|---|---|---|---|---|---|---|
| rout-spec | 0 | CC0-1.0 | settled-adr000 | public | governance, gitleaks, scorecard, licence | - | _/10 |
| rout-tcb | 0 | MPL-2.0 | recommendation-pending-owner-decision | public | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | - | _/10 |
| rout-core | 0 | MPL-2.0 | settled-adr000 | public | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | - | _/10 |
| rout-os | 1 | AGPL-3.0-only | recommendation-pending-owner-decision | private-until-audit-then-public | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | production | _/10 |
| rout-admin | 1 | AGPL-3.0-only | recommendation-pending-owner-decision | private | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | production | _/10 |
| rout-connectors | 2 | MPL-2.0 | recommendation-pending-owner-decision | public | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | production | _/10 |
| rout-mail | 1 | AGPL-3.0-only | recommendation-pending-owner-decision | private-until-audit-then-public | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | production | _/10 |
| rout-post | 1 | AGPL-3.0-only | recommendation-pending-owner-decision | private-until-audit-then-public | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | production | _/10 |
| rout-web-public | 3 | CC0-1.0 | recommendation-pending-owner-decision | public | governance, gitleaks, scorecard, licence, codeql | production | _/10 |
| rout-desktop | 2 | MPL-2.0 | recommendation-pending-owner-decision | public | governance, gitleaks, scorecard, licence, codeql, cargo-vet, tests | - | _/10 |
| rout-ios | 2 | MPL-2.0 | recommendation-pending-owner-decision | public | governance, gitleaks, scorecard, licence, codeql, tests | - | _/10 |
| rout-android | 2 | MPL-2.0 | recommendation-pending-owner-decision | public | governance, gitleaks, scorecard, licence, codeql, tests | - | _/10 |
| rout-ops | 1 | MPL-2.0 | recommendation-pending-owner-decision | private | governance, gitleaks, scorecard, licence, codeql, cargo-vet | production | _/10 |

## Scoring rubric (per repo, 1 point each, evidence link required per point)

1. Forgejo canonical repo exists; main + v0.1 tag hardware-signed by owner.
2. GitHub mirror exists with exact policy visibility; mirror push is fast-forward/signed only.
3. protect-main ruleset active, 0 bypass actors, linear + signed + PR review rules as policy.
4. protect-releases tag ruleset active (v*), 0 bypass, deletion/force/update blocked, signed tags.
5. Strict required status checks green on a real PR (all policy checks for this repo).
6. Actions: read-only default, cannot approve PRs, selected actions, SHA-pinned, persist-credentials false, harden-runner first step.
7. Secret scanning + push protection + validity + non-provider patterns enabled; gitleaks check green.
8. CodeQL (code repos) / cargo-vet (Rust repos) / Scorecard checks green with published results.
9. Dependabot alerts + security updates on, cooldown >= 7d in .github/dependabot.yml.
10. LICENSE (policy SPDX), SECURITY.md, CODEOWNERS present on main; wiki/projects/discussions off; auto-delete branches on.

A point without a dated evidence link (API output, screenshot, CI run) scores 0.
NOT_CREATED is the correct state for all 13 until the ADR-000 cut gate opens.

Defaults snapshot: cooldown 7d (major 14d), approving reviews >= 1, strict status checks on, squash-only merges.
