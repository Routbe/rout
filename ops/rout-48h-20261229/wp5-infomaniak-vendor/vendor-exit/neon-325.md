# ROUT / Delplanche — Neon exit #325 (EU-PostgreSQL, pending owner GO)

Starting fact: `DATABASE_URL` still points at Neon in production. Target:
own PostgreSQL in `rout-prod-core` (private network, mTLS, LUKS2 volume),
backups to `rout-worm-vault` with Object Lock, PITR proven by restore drill
before cutover — a backup that has not been restored is not a backup.

## Phases

0. **Measure** (read-only): database size, WAL rate, table/row counts,
   connection profile. Sizing must respect the ≤8 GiB/node ceiling.
1. **Stand up target** in `rout-prod-core`: PostgreSQL, TLS-only, SCRAM,
   least-privilege roles (app role ≠ admin role ≠ backup role), RLS posture
   carried over, `pgBackRest`-style PITR to WORM storage.
2. **Restore drill gate**: restore a production snapshot into the target,
   run the full verification query set (row counts per table, checksum
   sample, migration level), measure RTO. No drill pass = no cutover.
3. **Logical replication** Neon → target; monitor lag to ~0; verify
   sequences, extensions and collation parity.
4. **Cutover window** (own GO, one live mutation): freeze writes briefly
   (maintenance response, not data loss), drain replication, flip
   `DATABASE_URL` in a new generation, health + smoke (login/passkey,
   profile read/write) on v9, keep Neon read-only as rollback.
5. **Observation** 7 days: error rate, latency, backup/PITR success daily.
6. **Decommission**: revoke Neon credentials, delete project, rotate any
   secret that ever transited Neon tooling. Separate GO.

## Rollback

Before step 4: abort freely, production untouched. During/after step 4:
flip `DATABASE_URL` back to Neon (still read-only-warm) in a new
generation; writes accepted by the target during the window are replayed
from the audit log before any second attempt. Neon is not deleted until
the observation window passes, so rollback stays real, not theoretical.

## Gates that block

- PITR restore drill not proven against Object-Lock storage.
- Replication lag not ~0 or sequence parity unverified.
- Backup A+C (two independent copies) not proven before the migration
  generation.
- Any step bundled with auth/nft/encode changes — one topic per generation.
