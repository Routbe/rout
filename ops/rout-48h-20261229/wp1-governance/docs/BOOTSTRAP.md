# Bootstrap / v0.1 procedure (per repo, at cut time only)

Preconditions: #326/#325 done, explicit owner GO naming this repo, licence
decision recorded if the policy value is still a recommendation, second
trusted reviewer available (or explicit time-boxed phasing decision).
Nothing here runs during the gen59 freeze.

## Principle

Forgejo is canonical. GitHub is a signed read-only mirror. The first commit
and the v0.1 tag are hardware-signed by the owner. No bot/API-created
initial commit, no auto_init, no licence template from a hosting UI: an
unsigned root commit can never be repaired without rewriting history.

## Steps

1. Owner creates the empty Forgejo repo (no initial commit) with the exact
   ADR-000 name. Branch protection on Forgejo mirrors policy: no force, no
   deletion, signed commits, PR review rules.
2. Owner prepares the bootstrap tree locally: `LICENSE` (canonical text for
   the policy SPDX, SHA-256 recorded), `SECURITY.md`, `CODEOWNERS` (real
   owner team handle), `README.md` (attribution ROUT / Delplanche only),
   `.github/dependabot.yml` (cooldown kept), `.github/workflows/governance.yml`
   (all-zero SHA placeholders replaced with real pinned SHAs).
3. Owner commits on `main` with the hardware key and signs the commit.
   Record commit SHA + signature verification output in the cut proof.
4. Owner tags `v0.1.0` as a signed annotated tag pointing at the bootstrap
   commit (or at the first real content commit if content lands same day;
   never tag an unsigned commit). Verify tag signature.
5. Push `main` + `v0.1.0` to Forgejo. Verify on Forgejo: signatures shown
   verified, protection active, force-push and deletion rejected (negative
   test with a throwaway branch/tag, evidence recorded).
6. Create the GitHub mirror repo via OpenTofu (`apply_enabled=true`,
   `repos_to_cut` containing only this repo, one repo per apply). Mirror
   push is fast-forward/signed only; the mirror credential can push only
   to this repo and cannot change settings.
7. Apply rulesets/Actions/security settings via the same OpenTofu run.
   Enable provider-gap items (validity checks, non-provider patterns,
   private vulnerability reporting) via API/UI with screenshot evidence.
8. Run `tools/drift_audit.py --github-api` (read-only token, env only).
   Expected: 0 DRIFT, 0 UNVERIFIED for this repo; other 12 NOT_CREATED.
9. Negative tests on the mirror, evidence recorded: force-push to main
   rejected, delete main rejected, delete v0.1.0 rejected, unsigned commit
   PR blocked, PR without code-owner/last-push approval blocked, Actions
   token cannot approve a PR, secret push blocked by push protection
   (use a provider test secret pattern, never a real secret).
10. Fill `scorecard/TEMPLATE.md` copy for this repo. 10/10 with evidence
    before announcing. Set `apply_enabled` back to false; revoke/expire
    the apply token; archive plan + apply logs + drift output in the proof.

## Cross-repo releases after bootstrap

Signed tags + SHA-256 pinning of sibling repos, Expand-and-Contract for
interfaces (ADR-000). A release tag is never moved or deleted; a bad release
gets a new patch tag and a signed advisory in rout-spec.
