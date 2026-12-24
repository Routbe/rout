# pgBackRest WORM — bucket ceremony and negative proofs

Status: **design-only, 2026-12-24.** Nothing here creates a bucket, a key
or a backup. Every step needs the fase-3 GO from
[`docs/POSTGRES-EU-PAD-A.md`](../../../docs/POSTGRES-EU-PAD-A.md), and
resource creation/spending its own approval. This file exists so the
ceremony is executed from a checklist with proofs, not improvised.

## Why three layers, not one

Object Lock alone is not the design. The guarantee is the combination:

1. **IAM without delete** — the daily backup key can read and write in
   the backup project and cannot delete anything, locked or not. A
   stolen backup key can add garbage; it cannot erase history.
2. **Object Lock COMPLIANCE, 30 days** — even a key *with* delete, and
   even the account owner, cannot delete or overwrite a locked version
   before its retention expires, and the period cannot be shortened.
3. **Client-side encryption** (`repo1-cipher-type=aes-256-cbc`,
   passphrase in dual-recipient age custody) — the bucket content is
   useless without the passphrase, so a provider-account compromise is
   not a data compromise.

Retention alignment (see `pgbackrest.conf.example`): lock 30 d <
pgBackRest full retention 35 d, differential 14 d. Expire only targets
objects past the lock. If these numbers ever change, change them
together or expire starts failing against locked objects and real
alarms drown in expected noise.

## Ceremony (owner clicks + Muse verification, in this order)

1. **Separate Scaleway project** for backups only. IAM grants are
   project-scoped; the app buckets and their keys must never share a
   project with the backup bucket.
2. **Bucket** in fr-par, private, versioning enabled, Object Lock
   enabled, server-side encryption on. Do not trust the create-time
   flags: read the configuration back (`GetObjectLockConfiguration`,
   `GetBucketVersioning`) and record the returned values. Object Lock
   cannot be switched off once enabled; a bucket created wrong is
   replaced, not repaired.
3. **Default retention**: COMPLIANCE, 30 days, as bucket default so
   every pgBackRest object is locked without per-object headers.
4. **Backup IAM application** in the backup project only:
   `ObjectStorageObjectsRead` + `ObjectStorageObjectsWrite` +
   `ObjectStorageBucketsRead`. Explicitly **no**
   `ObjectStorageObjectsDelete`, no `ObjectStorageBucketsDelete`.
   Key expiry 1 year, preferred project = backup project, name and
   description following the existing key convention. The key value
   goes through the secure card into custody; it never appears in
   chat, logs or git.
5. **Expire IAM application**, separate, same project, read + delete,
   key held only in custody and used only for the expire ceremony
   below. It is never installed on the DB node.
6. **Lifecycle backstop rule**: expire noncurrent versions after
   45 days, so storage cannot grow without bound if the expire
   ceremony is skipped. Lifecycle deletion is provider-side and
   still cannot touch a version inside its lock period.
7. **Custody**: cipher passphrase + both keys into the dual-recipient
   age bundle (v9 + owner SSH key), fresh dated export, and the
   owner's blind decryption proof **before** the first real backup.
   A WORM backup whose passphrase is unproven is not a backup.

## Canary proofs (all must pass before stanza-create on real data)

Run against a throwaway prefix in the real bucket, with the real
backup key, and record exact outputs in the fase-3 report:

- [ ] Put a canary object; read back its retention: mode COMPLIANCE,
      retain-until ≈ now + 30 d.
- [ ] Delete the canary version with the **backup key**: must fail
      (no delete permission).
- [ ] Delete the canary version with the **expire key**: must still
      fail (Object Lock). This is the proof that distinguishes WORM
      from a permission setting.
- [ ] Overwrite the canary key: creates a new version; the locked
      version remains readable by version ID.
- [ ] Shorten the canary retention: must fail.
- [ ] Put with a wrong-region endpoint / wrong project key: must
      fail (proves project scoping, not just bucket naming).
- [ ] `pgbackrest stanza-create` + `check` against the canary
      stanza; first full backup of a synthetic database; restore it
      to a scratch node; parity snapshot of the restored database
      equals the source snapshot (`scripts/parity.ts compare`).

## Restore drill (the backup is the drill)

Weekly, automated, alarmed on failure:

1. PITR-restore the latest backup + WAL to a scratch database/node
   (never over production, name must end in `_drill`).
2. Verify: schema level, per-table parity snapshot against the last
   production snapshot (counts may only have grown), audit
   hash-chain head present, RLS probes green.
3. Negative: attempt one delete of a locked object with the backup
   key; expect refusal; log it as proof, not as an error.
4. Record duration; that number is the real RTO and feeds the
   Pad A availability claim. No drill, no claim.

First drill **before** cutover, on rehearsal data. The kDrive leg
(age-encrypted copy of the latest full + WAL manifest, dual-recipient,
SHA-256 manifest, download-back check) is the second,
provider-independent copy; its sync mechanism is proven in the same
fase, not assumed.
