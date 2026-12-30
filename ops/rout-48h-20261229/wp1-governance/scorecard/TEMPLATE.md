# Scorecard template (per repo, per cut)

Copy into the cut proof for one repo. Score only with dated evidence links.

- Repo:
- Cut date / owner GO reference:
- Forgejo canonical URL:
- GitHub mirror URL:
- Bootstrap commit SHA (hardware-signed by owner):
- v0.1.0 tag SHA (signed):
- Policy version:

| # | Control | PASS/FAIL/UNVERIFIED | Evidence (link/date) |
|---|---|---|---|
| 1 | Forgejo canonical; main + v0.1 hardware-signed | | |
| 2 | Mirror visibility = policy; fast-forward/signed only | | |
| 3 | protect-main active, 0 bypass, linear+signed+review rules | | |
| 4 | protect-releases v* active, 0 bypass, signed tags | | |
| 5 | Strict required checks green on a real PR | | |
| 6 | Actions read-only, no PR approval, SHA pins, harden-runner | | |
| 7 | Secret scanning + push protection + validity; gitleaks | | |
| 8 | CodeQL / cargo-vet / Scorecard green, results published | | |
| 9 | Dependabot alerts+updates, cooldown >= 7d | | |
| 10 | LICENSE/SECURITY/CODEOWNERS; wiki/projects/discussions off | | |

Total: _/10. Any FAIL blocks announcing the repo. UNVERIFIED is not PASS.
