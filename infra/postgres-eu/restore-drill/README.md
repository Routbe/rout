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

Honest scope: this is the logical-backup + age custody path (the
kDrive second-copy shape). It does not prove pgBackRest PITR/WAL
replay, Scaleway Object Lock, or a production restore; those
remain gated on `../pgbackrest/WORM-PROOF.md` and the runbook
drill against real custody. The CI write-once store is a
read-only file + manifest, not WORM storage. #325 stays inert:
no resources, no cutover, no production contact.
