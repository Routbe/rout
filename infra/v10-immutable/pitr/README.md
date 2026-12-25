# Three-domain PITR: design + drill

Domains: db-identity, db-public, db-audit. Separate clusters,
separate base backups, separate WAL archives, one aligned recovery
target. Cross-domain flows are outbox/eventual (audit relay from
identity, signed verified-claims projection into public); the
restore procedure must therefore prove the three domains agree at
the target, not merely that each one starts.

## Transport under zero-outbound DB nodes

DB nodes initiate no connections (../nft/db-*.nft), so classic
`archive_command` push to object storage is impossible by design.
Backup is pull-based: the backup node connects inbound (the one
extra input rule on DB nodes) and runs base backup + WAL streaming
(`pg_basebackup` / `pg_receivewal` replication protocol). WAL
therefore leaves only to the backup node, which encrypts and ships
to object storage; the DB node never holds storage credentials.
RPO is bounded by WAL streaming lag, alarmed on the backup node;
a dead backup node is a loud RPO incident, not silent data loss,
because the DB keeps WAL until the slot advances (slot retention
cap + disk alarm required at provisioning, else a dead puller
fills the DB disk: name it, alarm it).

## Alignment procedure (what drill.sh proves)

1. Base backups per domain; WAL archived per domain.
2. Restore each domain to the same `recovery_target_time`.
3. Assert cross-domain marker present / post-target writes absent
   in all three; no dangling public -> identity references; audit
   hash chain re-verifies.
4. Negatives fail closed: truncated archive does not silently
   promote before target; foreign-domain WAL is refused.
5. RTO measured and printed.

Production restore adds: choose target from the incident timeline
(before the bad write, after the last known-good outbox relay),
restore to fresh nodes, run the same assertions against real
schema invariants, then cut over per domain in id -> audit ->
public order with the outbox relay paused until all three agree.

## Not proven by the drill

Backup encryption/custody, object-storage immutability (Object
Lock on Infomaniak is unproven), pull transport over the real
network, restore of production-sized data within an RTO budget,
and Patroni/HA interplay (infra/postgres-ha proves pgBackRest
encrypted backup + sync replication separately). Staging gates,
each with its own akkoord.
