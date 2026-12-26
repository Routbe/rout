# Runbook — parallel build and cutover beside Neon (Pad A)

`DATABASE_URL` stays on Neon through every step until the cutover
generation. Each numbered block is its own GO with its own proof;
nothing bundles auth, migration, network and database switches.
Design: `docs/POSTGRES-EU-DC4A-BLUEPRINT.md`, parity tool:
`infra/postgres-eu/scripts/parity.ts`.

## Before the window (parallel, production untouched)

1. Fase 0 measurements recorded: Neon PG major/region, DB size,
   largest tables, dump duration. Dump/restore vs logical
   replication decided on that evidence.
2. Fase 2 rehearsal green at least twice: dump → restore on a
   throwaway node with this exact IaC/config, parity exact,
   role/TLS negatives refused, LUKS unlock drill timed, PITR drill
   green, app smoke against the rehearsal DB. Measured downtime
   fits the window with margin.
3. Fase 3 production DB node built: private-only topology verified
   (no public IP, portscan from internet shows no 5432/6432),
   backup chain + WORM canary proofs green, custody proof of LUKS
   recovery + pgBackRest passphrase done.
4. v9 second NIC on `rout-db-net` (10.10.4.11) as its own
   generation; mTLS probe v9 → PgBouncer green while the app still
   uses Neon. Rollback of that generation touches no database.
5. Rollback criteria written down before the window: which error,
   within what time, who decides. Neon snapshot/branch taken.

## Cutover window

1. Freeze writes (maintenance mode); confirm audit outbox pending
   is 0 on Neon.
2. Final dump from Neon with target-version `pg_dump` (custom
   format, with privileges), or logical-replication catch-up if
   fase 0 chose that path.
3. Restore on the EU node; `parity.ts snapshot` on both sides,
   `compare` exact (sequence-ahead and version warnings only).
   Any unexplained diff stops the cutover; Neon remains primary.
4. Re-run `postgres/roles.sql` for the audit append-only contract;
   expected parity delta afterwards is exactly the documented
   `rout_admin_read` policies + FORCE RLS, nothing else.
5. Switch the DATABASE_URL set (app/auth/system/omni) as its own
   v9 generation, Neon config as rollback pin. No schema migration
   in the same generation.
6. Prove: health on both hosts IPv4+IPv6, schema level unchanged,
   timers, console, passkey login, OIDC, profile, QR, mail smoke,
   WAL archiving spool draining, first pgBackRest backup started.

## 72h fallback and Neon exit

- Neon untouched and reachable for 72h; daily delta dump of the
  new DB; no schema migrations in the window.
- Rollback after first real writes is not lossless without delta
  export; there is no reverse replication. The pre-written
  criteria decide, not improvisation.
- After 72h green, Neon exit is a separate GO: revoke roles,
  delete project, verify no DATABASE_URL anywhere points at Neon,
  and only then consider the Neon credential rotation closed by
  exit. If cutover slips more than 2–3 weeks before this point,
  rotate the Neon login separately instead of waiting.
