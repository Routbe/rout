# infra/postgres-eu — EU-PostgreSQL Pad A parity package

Inert until the fase gates in
[`docs/POSTGRES-EU-PAD-A.md`](../../docs/POSTGRES-EU-PAD-A.md) are
approved one by one. Nothing in this directory connects to Neon, the
live v9 node, DNS or Infomaniak by itself.

| Piece | What it proves / does |
|---|---|
| `scripts/parity.ts` | Read-only snapshot (per-table row count + order-independent SHA-256, sequences, `schema_migrations` hash, definer/policy/RLS/extension/role structure, audit head + outbox pending) and a strict compare: exact everywhere, sequences may only be ahead, server-version difference is a warning. Output is counts and hashes only, never row content. |
| `postgres/roles.sql` | The four Pad A cluster roles (`rout_owner`, `rout_app` capability set, `rout_admin`, `rout_backup`) on a fresh cluster: cert-only logins, one capability per runtime login, non-superuser pgBackRest rights without table reads, audit append-only contract. Idempotent, self-asserting. |
| `pgbackrest/pgbackrest.conf.example` | Single-node WAL archiving + encrypted backups to Scaleway fr-par; retention (35 d full / 14 d diff) aligned above the 30 d Object Lock. |
| `pgbackrest/WORM-PROOF.md` | Bucket/IAM ceremony, canary negative proofs (delete with backup key fails, delete with expire key still fails), weekly PITR restore drill. |
| `.github/workflows/postgres-eu-parity.yml` | Real PostgreSQL 18 in CI: synthetic schema, `roles.sql`, parity snapshot/compare green, one mutated row makes compare fail, role probes refuse with 42501. |

## Cutover order (fase 4, each step its own proof)

1. Freeze writes; final dump (or replication catch-up) from Neon.
2. Restore on the EU node; `parity.ts snapshot` on both sides;
   `compare` must be exact (sequence-ahead and version warnings only).
3. Re-run `postgres/roles.sql` to apply the audit append-only
   contract. Expected parity delta afterwards, and nothing else:
   +1 `rout_admin_read` policy per audit table, FORCE RLS on both.
   Record that delta explicitly; an unexplained diff stops the
   cutover.
4. Only then switch `DATABASE_URL` (+ auth/system/omni URLs) as its
   own v9 generation with the Neon config as rollback pin.
5. 72 h Neon fallback untouched; teardown only on a separate GO
   after the backup custody proof.

## Honest gaps (not proven by this package)

- Parity has never run against the real Neon database or a real
  restore of it; fase 0 measurements (PG version, size, dump
  duration) and the fase 2 rehearsal decide dump/restore vs logical
  replication.
- The WORM bucket, IAM keys and canary proofs do not exist yet;
  `WORM-PROOF.md` is the checklist, not the evidence.
- Private-network reachability, LUKS unlock drill, PgBouncer mTLS
  and app smoke on staging are fase 2/3 proofs, not claims here.
- CI proves the package on synthetic data with real PostgreSQL 18;
  it does not prove the production schema restores cleanly. That is
  the rehearsal.
