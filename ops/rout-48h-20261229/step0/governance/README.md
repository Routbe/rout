# Governance solo-owner deadlock — Phase A / Phase B split

Attribution: ROUT / Delplanche. Date: 2026-12-30. Status: design only,
nothing applied to any live repository, no repository created.

## Problem

`wp1-governance/policy/repos.json` requires, for all 13 ADR-000 repos:
`required_approving_review_count >= 1` + `require_code_owner_review` +
`require_last_push_approval`, with `bypass_actors: []`. With one human
maintainer this is a deadlock: the author cannot approve their own pull
request, and there is no bypass. `main` would be unmergeable by design.

## Split (only the review fields differ)

| Control | Phase A Solo Sovereign | Phase B Multi-Maintainer |
|---|---|---|
| required_approving_review_count | 0 | >= 1 |
| require_code_owner_review | false | true |
| require_last_push_approval | false | true |
| bypass_actors | [] | [] |
| required_signatures (hardware-signed) | true | true |
| required_linear_history | true | true |
| deletion / non_fast_forward | forbidden | forbidden |
| strict required status checks | true | true |
| CodeQL / cargo-vet / gitleaks | required where code/Rust | same |
| merge method | squash only | squash only |
| thread resolution | required | required |

Phase A removes only the impossible self-approval. The substitute control
is: Draft PR, full strict CI (governance/gitleaks/scorecard/licence, plus
codeql/cargo-vet/tests for Rust repos), hardware-signed commits, linear
squash history, and zero bypass actors — the owner is bound by the same
ruleset as everyone else.

Phase B starts when a second human maintainer with a hardware signing key
and a CODEOWNERS entry exists and has merged at least one reviewed PR. The
flip is one policy PR changing only the three review fields.

## Files

- `phase-a-solo-sovereign.json` — full 13-repo policy, Phase A.
- `phase-b-multi-maintainer.json` — full 13-repo policy, Phase B.
- `validate_phases.py` — stdlib validator; also proves the phases differ
  only in review fields + phase metadata.
- `test_validate_phases.py` — 6 tests incl. negative cases (Phase A count
  1 rejected, Phase B without code-owner rejected, bypass actor rejected,
  unsigned rejected, extra diff rejected).

## Deviation from the 48h bundle (strengthening)

`rout-ops` lists `rust` as a language but had no `tests` required check in
the original policy. Both phase files add `tests` to `rout-ops`
required_status_checks. The original bundle files are preserved unchanged
beside this addendum.

## Validation (2026-12-30, local)

- `python3 validate_phases.py` — PASS (3 lines).
- `python3 -m unittest test_validate_phases` — 6 tests OK.
- BLOCKED (honest): `tofu validate` — no tofu/terraform binary on this
  machine; GitHub ruleset apply — not attempted, design only, and the 13
  repos do not exist yet (0 empty repos rule).
