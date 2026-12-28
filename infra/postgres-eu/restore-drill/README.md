# Restore drill (CI) — prep for #325

Automated ephemeral drill for the age-encrypted backup copy:
source PostgreSQL 18 → `roles.sql` + synthetic seed → `pg_dump`
→ age-encrypt (ephemeral CI identity, generated and destroyed in
the run) → write-once store with SHA-256 manifest → decrypt →
restore into a fresh PostgreSQL 18 → re-apply `roles.sql` →
verify → teardown (trap, also on failure).

Verified on the restored cluster, with negatives that must fail:
FORCE RLS on users + audit tables (owner bound too), subject-GUC
row visibility (own row only, no GUC = zero rows, cross-subject
insert refused, `row_security=off` refused, app cannot disable
RLS or grant itself rights), INSERT-only audit for the app
capability (SELECT/UPDATE/DELETE refused), admin read-only audit
(UPDATE/DELETE/TRUNCATE refused), tampered age ciphertext and
wrong age identity refused, manifest catches a mutated object.

## PITR/WORM drill (`pitr-drill.sh`)

Offline pgBackRest drill against a local S3 store with Object
Lock COMPLIANCE (SeaweedFS; MinIO community images are no longer
anonymously pullable): bucket created lock-enabled, default
retention COMPLIANCE read back, canary delete/shorten refused;
PostgreSQL 18 source archiving WAL via pgBackRest (repo cipher
`aes-256-cbc`, TLS to the store verified against a drill CA, no
verification-off switch) into the locked bucket; full backup,
post-backup row, captured target timestamp, post-target row,
WAL switch; restore into a fresh cluster at the target and
verify the post-target row is absent while pre-target rows are
present. Then negative proofs on the locked WAL object itself:
delete of the locked version refused, retention shortening
refused, overwrite tamper leaves the locked version
byte-identical (SHA-256) under its version ID.

Honest scope: the age drill proves the logical-backup + age
custody path (kDrive second-copy shape); the PITR drill proves
pgBackRest/PITR mechanics and S3 Object Lock COMPLIANCE
semantics against a local store. Neither proves Scaleway
Object Lock, IAM-without-delete, or a production restore;
those remain gated on `../pgbackrest/WORM-PROOF.md`'s canary
and the runbook drill against real custody. #325 stays inert:
no resources, no cutover, no production contact.
