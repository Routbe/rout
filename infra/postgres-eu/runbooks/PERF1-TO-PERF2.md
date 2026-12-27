# Runbook — CEPH_1_perf1 start to CEPH_1_perf2 (exact)

Start state: data volume `rout-db-data` on `CEPH_1_perf1`
(500 IOPS / 200 MB/s), the documented default type. `CEPH_1_perf2`
(1.000 IOPS / 400 MB/s) is available on request only; activation
for the project runs through Infomaniak ticket
**#INK-WZY-83648-794**. perf2 is not a start blocker and not a
planned date until Infomaniak confirms activation in that ticket.

Trigger to run this runbook, all three required:

1. Ticket #INK-WZY-83648-794 confirms perf2 is active for the
   project, and states whether Cinder retype perf1 → perf2 on an
   existing volume is supported. Online retype behaviour is
   unproven; plan downtime either way.
2. A measured reason or a deliberate decision: rehearsal/production
   IOPS and WAL/checkpoint latency on perf1 are recorded, so the
   before/after comparison is measurement, not feeling.
3. Own GO for the window, with rollback criteria written down.

## Common preparation (both paths)

1. Fresh pgBackRest full backup + WAL archive caught up (spool
   empty), PITR drill green within the last week.
2. `parity.ts snapshot` of the production DB stored with the
   window report.
3. Baseline measurement with the rehearsal profile (same fio /
   pgbench parameters as fase 2) recorded.
4. Freeze writes (maintenance / PgBouncer `PAUSE`), stop
   PostgreSQL cleanly, unmount `/srv/dbdata`,
   `cryptsetup close rout-db-data`, detach the volume from
   `rout-db-1`. Verify detach in OpenStack before continuing.

## Path A — Cinder retype (only if Infomaniak confirmed support)

1. Remove or clone volume snapshots first; a volume with snapshots
   cannot retype/migrate.
2. Retype exactly:
   `openstack volume set --type CEPH_1_perf2 --retype-policy on-demand <volume-id>`
   (equivalent: `cinder retype --migration-policy on-demand
   <volume-id> CEPH_1_perf2`).
3. Wait for a terminal state, then prove with
   `openstack volume show <volume-id>`: type is `CEPH_1_perf2`,
   size unchanged, status `available`. `migration_status` alone
   is not proof.
4. Re-attach to `rout-db-1`, LUKS unlock via console, mount on the
   recorded filesystem UUID, start PostgreSQL/PgBouncer.
5. Parity snapshot exact vs preparation (sequences ahead-only),
   smoke, unfreeze writes.
6. Same change, no exceptions: set `data_volume_type =
   "CEPH_1_perf2"` and `perf2_activation_ref` in tfvars and commit,
   so plan and reality cannot diverge.
7. If retype fails or stalls: do not force it. The volume stays on
   perf1 or Cinder rolls it back; re-attach, unlock, restart,
   unfreeze, and put the exact error in ticket #INK-WZY-83648-794.
   Path B or postponement is the next decision. Data also lives in
   the pgBackRest chain; the volume is never the only copy.

## Path B — snapshot/clone to a new perf2 volume (fallback)

1. Create `rout-db-data-perf2`, type `CEPH_1_perf2`, same size or
   larger, same AZ as the node.
2. Block-copy path: snapshot the old volume, create the perf2
   volume from that snapshot if type selection on snapshot-restore
   is allowed; the LUKS header and filesystem UUID travel with the
   copy. Otherwise restore path: fresh LUKS2 volume with the same
   slot semantics, pgBackRest PITR restore, fresh custody for the
   new recovery passphrase.
3. Attach the perf2 volume, unlock, mount (UUID unchanged on the
   block-copy path; on the restore path update crypttab/mount unit
   in the same change), start PostgreSQL/PgBouncer.
4. Parity exact vs preparation, smoke, unfreeze writes.
5. Keep the old perf1 volume untouched until a PITR drill on perf2
   is green plus 72h observation; deleting it is a separate GO.
6. Same change: `data_volume_type = "CEPH_1_perf2"` +
   `perf2_activation_ref` in tfvars, committed.

## After either path

- Repeat the baseline measurement with the identical profile;
  report IOPS/latency before and after. Without that, no claim
  that perf2 improved anything.
- Node, flavor, network, certificates, roles, PgBouncer and
  PostgreSQL config and DATABASE_URL do not change in this window.
  Only the volume type (path A) or volume identity (path B) does.
- Update the blueprint status line and close the perf2 part of
  ticket #INK-WZY-83648-794 with the window report reference.
