# Track F — DB hardening draft (F0-safe, not a migration)

Conflict-free by construction: everything lives in `db-pending/hardening-draft/`
plus one new workflow file. No `src/` moves and no numbered migration:
this is not a `db-pending/` contract migration yet (per AGENTS.md staged
lockdowns, a contract waits there as a numbered file only once production
runs the matching EXPAND — this draft is one step earlier: design + replay
proof). It must not live under `db/`, where only numbered migrations plus
the snapshot and seed belong (migration-order invariant). Nothing here is
picked up by the migration replay (`.sql.draft`), the snapshot check, or
CI test discovery. Production use = numbered migrations, each with its own
akkoord, after F0.

## Measured baseline (db/0334, Track D, re-pinned by the matrix)

285 tables (183 identity / 81 public / 21 audit) · 598 SECURITY DEFINER
functions · FORCE RLS 7/285 · 173 TO-public policies on 119 tables ·
254 definers take the caller from GUC `rout.current_user_id`, 140 treat
empty context as system, 145 decide admin-ness from the GUC · forged
admin GUC as `rout_app` succeeds today.

## What the draft proves on a full offline PGlite replay

`bun db-pending/hardening-draft/privilege-matrix.ts` (negative tests first):

1. Baseline holes reproduced: forged admin GUC and empty-GUC-as-system
   both succeed as `rout_app`; honest member GUC gets 42501.
2. After applying `01`–`04` in the replay only:
   - `rout_app_public` (new public-process capability role):
     **0/598 definer EXECUTE, 0/285 table DML**, no membership in
     `rout_app`/`rout_auth`/`rout_system`; forged/empty/member GUC
     probes all **42501**.
   - `rout_auth`: 0/598 definers, DML on exactly the 6 Better Auth
     `neon_auth` tables; forged/empty GUC **42501**.
   - Better Auth contract (`03`): `rout_app` neon_auth access = 0
     tables (expand already shipped in db/0309; contract gates in file).
   - TO-public policies **173 → 0** (re-roled to
     rout_app/rout_auth/rout_system; public role deliberately excluded
     pending per-policy classification).
   - FORCE RLS **7 → 187** = every policy-bearing table. Remaining
     **98 tables have zero policies** and are NOT force-enabled blind
     (owner-deny would break definer paths); each needs a policy
     decision. (Track D counted 85 RLS-on-zero-policy + 13 RLS-off.)
   - Empty-GUC exemplar (`04`): `rout_system_caller()` keys "system"
     on the LOGIN (`session_user` membership), never on the GUC;
     `rout_any_admin` patched as the pattern for the other 139.
   - Matrix after draft: rout_app 493/598 definers + 141/285 tables,
     rout_system 91/598 + 0 tables, rout_auth 0 + 6, public 0 + 0.

## Honest gaps (not proven here)

- **Residual, pinned:** forged admin GUC as `rout_app` still succeeds
  after the draft. Only per-process LOGINs (public/admin/auth/system
  each a login that is a member of exactly one capability role) close
  it. The matrix asserts the hole is still open so that PR goes red
  and must update the pin.
- PGlite replay has one login (`postgres`); `session_user`-based
  system checks cannot be denial-proven in replay — only source-pinned
  plus execute-denial per role. Real proof = staging with the four
  logins, through Caddy, post-F0.
- 139 of 140 empty-context definers not rewritten: each needs caller
  classification (user/admin/system/public-safe) + own negative test.
  Inventory: definers whose body reads `rout_current_user_id()` and
  branches on `is null` (Track D auditor counts them).
- 98 zero-policy tables need per-table policy decisions before FORCE.
- `rout_app` still executes 493 definers / DML on 141 tables: the
  admin-vs-app split inside rout_app is the next classification pass,
  not this draft.
- No production, Neon, DNS, Vercel or org state was touched.

## Sequencing after F0 (each step own akkoord)

1. Per-process logins + `DATABASE_*_URL` split proven on staging.
2. Numbered EXPAND migration from `01`+`02` (roles, PUBLIC revokes,
   policy re-role, FORCE on policy-bearing tables) + matrix in CI.
3. Empty-GUC rewrite in classified batches from `04` pattern.
4. Better Auth contract (`03`) as a numbered `db-pending/` contract
   migration once the split is live, then into `db/` per staged lockdowns.
5. Zero-policy table policies, then FORCE to 285/285.
