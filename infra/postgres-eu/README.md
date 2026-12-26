# infra/postgres-eu — EU-PostgreSQL Pad A dc4-a blueprint package

Inert until the fase gates in
[`docs/POSTGRES-EU-PAD-A.md`](../../docs/POSTGRES-EU-PAD-A.md) and
[`docs/POSTGRES-EU-DC4A-BLUEPRINT.md`](../../docs/POSTGRES-EU-DC4A-BLUEPRINT.md)
are approved one by one. Nothing in this directory connects to Neon,
the live v9 node, DNS or Infomaniak by itself, creates a resource, or
contains a secret. `DATABASE_URL` stays on Neon until the cutover
generation; the EU node is built and proven in parallel first.

Decisions in one line: one private-only DB node in dc4-a
(≤ 8 GiB RAM, no public IP, 0 public 5432/6432), LUKS2 data volume
starting on `CEPH_1_perf1`, exact retype/clone path to
`CEPH_1_perf2` when Infomaniak ticket #INK-WZY-83648-794 activates
it, PgBouncer mTLS verify-full from v9 only, encrypted pgBackRest
PITR to Scaleway fr-par WORM + age copy to kDrive.

| Piece | What it proves / does |
|---|---|
| `../opentofu/environments/postgres-eu/` | DB node, private network/subnet/router, security group, data volume (`CEPH_1_perf1` default, perf2 precondition-gated on the ticket reference), mock-plan tests. Registered in the pre-apply gate so CI validates it; apply still needs fase GO + exact plan review. |
| `cloud-init/db-node.yaml.tftpl` | Bootstrap preparation only: hardening, users/dirs, tool checks, console-visible `ROUT_DB_STEP` markers. No secret, no LUKS format, no cluster init — those are ceremonies. |
| `network/db.nft` | Host nftables default-drop mirroring the security group: 6432/5432 only from v9 `10.10.4.11`, DHCP renewal allowed, egress allowlist, no SSH. |
| `postgres/postgresql.conf.example` | Private listen address, TLS 1.3, WAL archiving to pgBackRest (`archive_timeout=60s`), fsync on, 8 GiB start tuning marked MEASURE. |
| `postgres/pg_hba.conf.example` + `pg_ident.conf.example` | Cert-only mTLS verify-full from the app /32, PgBouncer ident map to runtime roles only, explicit reject default. No trust, no password login. |
| `postgres/roles.sql` | The four Pad A cluster roles (`rout_owner`, `rout_app` capability set, `rout_admin`, `rout_backup`): cert-only logins, one capability per runtime login, non-superuser pgBackRest rights without table reads, audit append-only contract. Idempotent, self-asserting. |
| `pgbouncer/pgbouncer.ini.example` | Transaction pooling, cert auth with CN = login role, verify-full to PostgreSQL, no shared pool password. |
| `pgbackrest/pgbackrest.conf.example` | Single-node WAL archiving + client-side encrypted backups to Scaleway fr-par; retention (35 d full / 14 d diff) aligned above the 30 d Object Lock. |
| `pgbackrest/WORM-PROOF.md` | Bucket/IAM ceremony, canary negative proofs (delete with backup key fails, delete with expire key still fails), weekly PITR restore drill. |
| `systemd/` | LUKS mount, PostgreSQL/PgBouncer units with sandboxing and memory caps, pgBackRest full/diff/check timers. PostgreSQL requires the LUKS mount; locked volume means visible failure. |
| `scripts/parity.ts` | Read-only snapshot (per-table row count + order-independent SHA-256, sequences, `schema_migrations` hash, definer/policy/RLS/extension/role structure, audit head + outbox pending) and a strict compare: exact everywhere, sequences may only be ahead, server-version difference is a warning. Output is counts and hashes only, never row content. |
| `scripts/validate-blueprint.py` | Static invariant checker over IaC + config + runbooks; mutation tests in `infra/tests/test_postgres_eu_blueprint.py` prove it bites. |
| `runbooks/` | `LUKS-UNLOCK.md`, `CUTOVER.md` (parallel beside Neon), `PERF1-TO-PERF2.md` (exact retype + clone fallback), `RESTORE-DRILL.md` (encrypted PITR). Each with gates and rollback. |
| `.github/workflows/postgres-eu-parity.yml` | Real PostgreSQL 18 in CI: synthetic schema, `roles.sql`, parity snapshot/compare green, one mutated row makes compare fail, role probes refuse with 42501. |
| `.github/workflows/infra.yml` | Pre-apply gate over all tofu environments including postgres-eu: fmt, validate, mock-plan tests, tflint, checkov, policy + blueprint unit tests. No cloud contact, no apply. |

## Cutover order (fase 4, each step its own proof)

Full procedure: `runbooks/CUTOVER.md`. Summary:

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
- Private-network reachability (including the v9 second NIC),
  LUKS unlock drill, PgBouncer mTLS and app smoke on staging are
  fase 2/3 proofs, not claims here.
- `CEPH_1_perf2` activation and whether Cinder retype perf1→perf2
  is supported are open in ticket #INK-WZY-83648-794; the runbook
  plans downtime and a clone fallback either way.
- CI proves the package on synthetic data with real PostgreSQL 18
  and mock-plan topology; it does not prove the production schema
  restores cleanly or that any resource exists. That is the
  rehearsal, then the fase gates.
