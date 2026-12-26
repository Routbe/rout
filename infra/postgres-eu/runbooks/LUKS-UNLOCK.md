# Runbook — LUKS2 format, unlock, reboot drill (Pad A DB node)

Gates: fase-3 GO for formatting; unlock drill green in rehearsal
(fase 2) before cutover. No passphrase ever in git, cloud-init,
chat or a keyfile on the node. Design:
`docs/POSTGRES-EU-DC4A-BLUEPRINT.md`.

## One-time formatting ceremony (console, owner present)

Preconditions, all verified in the same session, fail-closed:

1. Volume identity: `lsblk -o NAME,SIZE,TYPE,FSTYPE,SERIAL` and the
   OpenStack volume ID from the plan match the attached device.
   Size equals `data_volume_size_gb`; it is not the root disk.
2. Empty proof: `cryptsetup isLuks <device>` fails AND
   `blkid <device>` shows no filesystem signature. If either shows
   existing data, stop: formatting an existing volume is the one
   irreversible mistake this runbook exists to prevent.
3. Custody ready: dual-recipient age recipients (v9 + Jona SSH)
   verified, recovery passphrase generated and sealed into custody
   before it is used, custody-proof scheduled.

Then, exactly:

```sh
cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 \
  --key-size 512 --hash sha512 --pbkdf argon2id <device>
# slot 0: owner passphrase, typed at the console by Jona
cryptsetup luksAddKey <device>
# slot 1: recovery passphrase from custody, typed once, never stored on node
cryptsetup open <device> rout-db-data
mkfs.xfs -L rout-db-data /dev/mapper/rout-db-data
blkid /dev/mapper/rout-db-data   # record filesystem UUID in fase-3 report
```

Write `/etc/crypttab` with `noauto` and the LUKS UUID, fill the
filesystem UUID into `srv-dbdata.mount`, mount, and only then
`initdb --data-checksums` on `/srv/dbdata/pgdata`. Record in the
report: volume ID, LUKS UUID, filesystem UUID, slot count
(`cryptsetup luksDump` header only, never key material), drill time.

## Unlock after reboot (the normal path, rehearsed)

1. Node boots; PostgreSQL/PgBouncer stay down because
   `srv-dbdata.mount` is not mounted. That is visible failure by
   design, not an outage to paper over.
2. Nova console login (break-glass key), then:
   `cryptsetup open <device> rout-db-data` with the owner
   passphrase, `systemctl start srv-dbdata.mount
   rout-postgresql.service rout-pgbouncer.service`.
3. Verify: mount is on the recorded filesystem UUID, PostgreSQL
   log shows clean recovery, `pg_isready` via PgBouncer mTLS probe
   from v9 succeeds, WAL archiving resumes (spool drains).
4. Record unlock-to-healthy duration. The drill target is set in
   rehearsal from measurement; an unmeasured drill is not green.

## Recovery slot use

Only when the owner passphrase is unavailable: decrypt the
recovery passphrase from dual-recipient custody offline, unlock,
then rotate both slots (new owner passphrase, new recovery
passphrase sealed into fresh custody) in the same window. A used
recovery passphrase is burned, never reused.

## Never

- No keyfile on the node, no passphrase in cloud-init/IaC/env files.
- No automatic unlock until vTPM is staging-proven and separately
  decided.
- No `cryptsetup luksFormat` on a volume that fails the empty proof.
