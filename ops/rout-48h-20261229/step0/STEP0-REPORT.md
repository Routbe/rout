# Step 0 report — ROUT Tier-S deepening

Attribution: ROUT / Delplanche. Date: 2026-12-30.
Boundary held: production gen59 frozen; 0 deploys, 0 merges to main,
0 live cloud/DNS/token/revoke actions; PRs #339, #343, #345-#354 untouched
(heads verified before and after, see below); isolated Draft branch only.

## 1. Routbe/rout-route-planner set private — PASS

Owner akkoord given for this exact action. Before: public, not archived.
`PATCH /repos/Routbe/rout-route-planner {"private": true}` via the
registered custom.github-pat helper, then fresh GET verified
`private: true, visibility: private`. No copy, no rename, not archived.
Public repos in org Routbe after: Routbe/rout, Routbe/VION only
(rout-route-planner gone from the public list). VION untouched — its
removal remains the owner's own separate call.

## 2. 48h bundle pushed to isolated Draft branch — see PR

Source `~/workspace/rout-48h-20261229/` contains 270 files (claimed 269;
one more than claimed, all 270 preserved byte-identical,
`step0/MANIFEST.sha256`, 0 staged mismatches). Pushed under
`ops/rout-48h-20261229/` — that path did not exist on main (404), so zero
overlap with main or the PQ-day PRs. 6 binary files preserved as-is
(5 tar.gz evidence/spec archives, 1 fuzz corpus file) via Git Data API
blobs, not the UTF-8-only snapshot push.

Secret scan before push (gitleaks binary not installed on this machine —
BLOCKED for gitleaks itself): pattern scan for GitHub/OpenAI/AWS/Slack/
Google/GitLab/npm tokens, private-key headers, age recipients/secrets,
bearer tokens, URL credentials, and assignment-style secrets. Result:
0 real hits; the single URL-credential match is the test fixture
`https://user:pass@example.com/` in wp3-split harness tests.
Attribution scan: private-name/@r.post/.you strings occur only inside
validator denylists, negative-mutation fixtures, and reports describing
the ban — not as attribution.

Note: Routbe/rout is a public repository, so this Draft branch/PR is
publicly visible like the rest of the repo. That is inherent to pushing
the bundle into Routbe/rout as instructed; flagged explicitly.

## 3. Governance solo-owner deadlock split — PASS (design)

`step0/governance/`: Phase A Solo Sovereign (required_approving_review_
count 0, no code-owner/last-push approval, hardware-signed, linear, no
force/delete, bypass_actors [], strict CI/CodeQL/cargo-vet/gitleaks) and
Phase B Multi-Maintainer (>= 1 review + code-owner + last-push). Full
13-repo policies both phases; validator + 6 tests PASS locally; phases
proven to differ only in review fields. One strengthening deviation:
rout-ops gained its missing `tests` required check. Nothing applied live;
tofu validate BLOCKED (no binary), 13 repos still do not exist.

## 4. node-forge diagnosis — PASS (read-only), patch post-PQ-day

Direct dependency `node-forge ^1.4.4` resolved 1.4.4 in bun.lock on main
e4f4c754; no transitive consumers in the lockfile. 23 GitHub advisories
affect 1.4.4 (10 high / 7 medium / 6 low); first patched up to 1.5.0;
0 advisories affect 1.5.0 (2026-12-30); existing range already allows it.
`bun audit` itself BLOCKED here (npm registry bulk endpoint 403).
Minimal plan in `step0/node-forge-diagnosis.md`: post-PQ-day Draft PR,
pin ^1.5.0 or remove if a full usage grep proves zero imports
(code search was incomplete — UNVERIFIED), CI audit green, own akkoord
and generation. No main mutation made.

## PQ-day PR heads (before = after, verified read-only)

#339 c656e569, #343 ff12a6c5, #345 0f86beee, #346 ecf56f89,
#347 ac128a33, #348 10b83af7, #349 6889f88f, #350 00c18b2b,
#351 7dd84080, #352 fd549af4, #353 79ff7b03, #354 334dc152.
All open Drafts, unchanged by this step. Main head at start:
e4f4c7549e90b3401235ecc25a6b4047540c3d47.
