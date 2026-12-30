# WP1 - Repo governance as code (ADR-000, 13 repos)

ROUT / Delplanche. Canonical git: own European Forgejo (hardware-signed
commits). GitHub org `Routbe`: signed read-only mirror only.

Status: design bundle, 2026-12-29. Production gen59 frozen. **0 repos are
created by this bundle.** ADR-000: 0 empty repos now, cut only after
#326/#325, in ADR-000 order, one repo per explicit owner GO.

## Layout

- `policy/repos.json` - single source of truth: all 13 repos, licence,
  visibility recommendation, rulesets (main + v* tags, 0 bypass, linear,
  signed, review rules, strict checks), Actions hardening, secret
  scanning, CodeQL/gitleaks/Dependabot-cooldown/cargo-vet/Scorecard,
  features off, auto-delete branches, required files.
- `policy/repos.yaml` - generated mirror of the JSON (do not edit).
- `policy/schema.json` - structural schema; semantic invariants live in
  the validator.
- `tofu/` - OpenTofu module reading the policy JSON. Fail-closed:
  `apply_enabled=false` and `repos_to_cut=[]` by default, so an accidental
  apply creates nothing.
- `tools/validate_policy.py` - policy validator (stdlib).
- `tools/drift_audit.py` - independent drift audit: `--offline` fixtures,
  `--self-test`, `--github-api` read-only GETs (token via env, never printed).
- `tools/generate_artifacts.py` - regenerates YAML, fixtures, scorecard.
- `tools/probe_rout_rulesets.py` - read-only probe used for the live
  Routbe/rout findings in REPORT.md.
- `tests/` - unittest suite incl. 26 negative policy mutations and the
  real 2026-12-29 Routbe/rout snapshot fixture.
- `templates/` - CODEOWNERS, SECURITY.md, dependabot (cooldown),
  governance workflow (SHA pinning, harden-runner, persist-credentials
  false), licence sources.
- `docs/BOOTSTRAP.md` - v0.1 bootstrap, owner hardware-signed main/tag.
- `docs/APPLY-CHECKLIST.md` - owner-GO apply window checklist.
- `scorecard/SCORECARD.md` - generated per-repo scorecard + rubric;
  `scorecard/TEMPLATE.md` - per-cut evidence template.
- `REPORT.md` - run report: live findings, test counts, PASS/FAIL/BLOCKED.

## Run

```sh
python3 tools/validate_policy.py
python3 tools/generate_artifacts.py
python3 tools/drift_audit.py --self-test
python3 tools/drift_audit.py --offline
python3 -m unittest discover -s tests -v
```
