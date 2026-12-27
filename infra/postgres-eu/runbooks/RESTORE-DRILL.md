# Runbook — encrypted PITR restore drill (Pad A)

A backup without a successful restore drill counts as
non-existent. First drill before cutover, then weekly. Repo and
WORM ceremony: `infra/postgres-eu/pgbackrest/WORM-PROOF.md`.

## Drill (scratch target, never in place)

1. Target is a throwaway volume/node or scratch directory on a
   staging node. Never restore over the only production copy.
2. Pick a recovery target time inside the retention window,
   ideally just after a known audit checkpoint.
3. Restore with pgBackRest from the encrypted Scaleway repo:
   `pgbackrest --stanza=rout --type=time --target="<timestamp>"
   --target-action=promote restore` into the scratch PGDATA.
   The repo passphrase comes from custody for the drill; a drill
   that cannot obtain it is a failed drill, recorded as such.
4. Start PostgreSQL on the scratch copy, private/loopback only.
5. Verify, all of them, recorded with numbers:
   - schema level and `schema_migrations` hash match production;
   - per-table row counts and parity hashes match the snapshot at
     the target time (or the documented delta);
   - audit hash-chain head verifies, outbox state explained;
   - RLS/role probes refuse what they must refuse;
   - page checksums clean (`checksum-page` on restore).
6. Negative proof on the same cadence: deleting a WORM object with
   the backup key fails, and with the expire key inside the lock
   window still fails (WORM-PROOF.md canary).
7. Tear down the scratch target; file the drill report with
   duration (that duration is the honest RTO), target time, and
   every verification result. A red drill blocks cutover and any
   volume-type window until green again.

## kDrive second copy

Monthly, prove the age-encrypted kDrive copy independently:
download back, SHA-256 manifest exact, decrypt with the custody
path, restore the contained full backup to scratch, same
verifications as above. Provider independence is only real when
this drill passes without Scaleway.
