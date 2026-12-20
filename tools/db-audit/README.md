# db-audit

Offline auditor for the committed schema snapshot (`db/schema.snapshot.json`,
schema level 0334). Zero dependencies, no database connection, no secrets.

```sh
node tools/db-audit/audit.mjs           # markdown report
node tools/db-audit/audit.mjs --json    # machine-readable report
node tools/db-audit/audit.mjs --check   # CI gate: registry exact + pinned counts
```

`REPORT-0334.md` is the generated report at db/0334; regenerate it with
`node tools/db-audit/audit.mjs > tools/db-audit/REPORT-0334.md` whenever a
migration moves a pinned count, and update the pin in `audit.mjs` in the
same PR with the reason.

## Classification rules (`classification.json`)

Every table is listed explicitly in exactly one target domain. There is no
keyword default: a new table fails `--check` until a human classifies it.

- **identity** (db-identity, 183): auth/session/credential/secret material,
  admin authority, verification, wallet/money identifiers, workspace
  membership and keys, and the whole `neon_auth` + `vault_enclave` schemas
  (except the vault audit log). Only the identity process may reach it.
- **public** (db-public, 81): product surface — profiles, bookings,
  workspaces content, social, commerce presentation, storage objects.
  Target is zero PII/auth material; the auditor flags every public table
  still carrying email/phone/IBAN/secret/token-shaped columns (12 at 0334)
  as a move-or-seal split blocker.
- **audit** (db-audit, 21): append-only evidence — security/admin/agent
  audit logs, checkpoints, disclosure logs, hash-chained booking events,
  treasury Merkle nodes/roots, ZK audit anchors. Append-only in Postgres
  is policy, not physics; the value is hash-chain + external witness.

Classification is target ownership, not a safety claim about today: all
285 tables still live in one database behind one shared `rout_app` login.

## What the numbers mean (0334)

- **89/274 foreign keys cross a domain boundary** (56 public -> identity,
  mostly to `public.users`). Each is a join a physical split must replace
  with an outbox/API flow with explicit consistency semantics; audit
  enqueue in particular must stay atomic with the action it records.
- **FORCE RLS on 7/285.** On the other 278 the table owner bypasses RLS;
  RLS there only constrains non-owner roles. 13 tables have RLS off
  entirely (all of `neon_auth` + `storage`), 85 have RLS on with zero
  policies (deny-all for non-owners, definer-only access).
- **173 policies are TO public** on 119 tables: they apply to every login
  role, present and future, not just `rout_app`. A future per-process
  login inherits them unless they are re-scoped first.
- **598 SECURITY DEFINER functions; 254 take the caller from the app-set
  GUC `rout.current_user_id`, 140 treat an empty context as trusted
  system, 145 decide admin-ness from that GUC.** While public and admin
  share `rout_app`, SQL execution as `rout_app` can forge an admin GUC or
  clear it to become system. Proven on a real replay in
  `src/test/db-audit-forged-admin-guc.test.ts` (expected-failure gate).
  The fix is per-process logins/roles plus role-aware helpers — a role
  split without a process split is theatre, and a capability token the
  app can mint itself is just the GUC with extra steps.

## Order of work this implies

1. Per-process DB logins + re-scope TO public policies + FORCE RLS,
   inside the current database (the forged-GUC gate turns red when done).
2. Split db-audit first (smallest, outbox pattern), then db-identity with
   the identity process, db-public as the residue.
3. Never reverse that order: a physical split before the role/GUC fix
   migrates the trust hole into three databases.
