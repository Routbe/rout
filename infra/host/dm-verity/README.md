# Read-only root with dm-verity

Target state for every node (edge, data, witness, admin): the root
filesystem is a dm-verity-verified, read-only image. A tampered or
corrupted root block fails verification and the kernel panics/restarts
instead of serving modified code. Writable state lives only on
explicit mounts: the DB volume (data nodes), `/srv/rout/*` data
directories, tmpfs for `/run` and `/run/rout-secrets`, and a small
overlay/tmpfs for `/etc` runtime files and `/var/log` shipping.

Honest boundary: without measured boot (TPM quote) the root hash in
the kernel command line is only as trustworthy as the image build and
boot path. The hash is therefore part of the signed release set: the
build publishes `root-hash` next to the image digest, the deploy gate
refuses a mismatch, and runtime attestation reports the live hash.
This directory is the build/verify tooling and the boot contract; it
is not proof that a given cloud image boots this way. That proof is a
staging gate: boot the image, confirm `verify-verity.sh` passes,
corrupt one root block in a throwaway copy, confirm boot failure.

## Build (image pipeline, offline)

```sh
build-verity-root.sh rootfs.img verity.img > root-hash.txt
```

`veritysetup format` with SHA-256, 4096-byte blocks, salt from the
release manifest. The root hash goes into the kernel command line
(`kernel-cmdline.example`) and the signed release manifest.

## Boot contract

- `systemd.verity_root_data=` / `systemd.verity_root_hash=` /
  `systemd.verity_root_options=` from the example, `ro` root,
  `panic-on-corruption` behaviour, no `verity` bypass flag.
- `/etc/fstab`: root `ro`, `/run/rout-secrets` tmpfs
  `mode=0700,nosuid,nodev,noexec`, data mounts `nosuid,nodev`.
- Updates are image replacements (A/B or rebuild via OpenTofu), never
  in-place package mutation of the verified root. `unattended-upgrades`
  applies to the image build, not the running root.
- Break-glass is the OpenStack console plus a signed recovery image;
  there is no writable-root fallback boot entry.

## Verify (staging gate and continuous check)

```sh
verify-verity.sh            # live node: root ro, verity active, hash match
EXPECTED_ROOT_HASH=... verify-verity.sh
```
