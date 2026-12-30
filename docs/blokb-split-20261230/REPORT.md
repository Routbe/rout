# Blok B track 4 — REPORT — ROUT / Delplanche

Verdict: **PASS (batch-0 scope)**. Production gen59 frozen; 0 merges,
0 deploys, 0 live/DNS/token mutations; PQ-day PRs #339, #343, #345–#354
untouched; Draft #364 read-only referenced, not modified.

## Deliverables (~/workspace/blokb-split-20261230/)
- `PLAN.md` — corrected baseline + drain batch 0 + batches 1–8.
- `ADR-open-sovereign-sender-attestation.md` — Draft ADR (unnumbered).
- `tools/recount_edges.py`, `edges-before.json`, `edges-after.json`.
- `repo/` — isolated clone at e4f4c75 with batch 0 applied (not pushed
  from here; PR payload in `pr/`).
- `pr/` — exact files sent to the Draft PR.

## Key findings
- WP3 static counts understated edges: incl. dynamic `import()`,
  admin→os+web = **432** (not 326), os→admin = **30** (not 7).
  os→admin 30 = 19 classifier mis-buckets + 6 admin tests + 1 allowed
  lazy shell + 4 real shared edges (exact lines in PLAN.md §1).
- Batch 0 (badge-claims split, SQL verbatim): os→admin 30→29,
  admin→os+web 432→430. Remaining real os→admin lines:
  contact-triage.server.ts:6, platform-features.server.ts:62,
  studio-profile.server.ts:183.

## Tests (isolated clone, bun install --ignore-scripts, 851 pkgs)
- vitest admin-import-boundary + stamp-rules + server-fn-auth-guard:
  **10/10 PASS**.
- `bun build` of the 3 touched modules: PASS (bundled, externals kept).
- Targeted tsc (4 badge files + transitive graph): **0 errors in touched
  files**; 152 pre-existing `@types/node`-missing errors in transitive
  files in this local install — environment, not this change.
- Full-repo `tsc --noEmit`: OOM at default 2 GB heap in this VM
  (exit 134) — UNVERIFIED locally; Draft PR CI is the real gate.

## BLOCKED / limits
- Standalone admin build remains FAIL (Draft #364) until batches 1–7;
  batch 0 does not claim it. Merge/deploy of this Draft needs separate
  owner GO after freeze. ADR is Draft, authorizes nothing.
Attribution: ROUT / Delplanche only.
