# ROUT / Delplanche — dm-verity + UKI recipe (edge image)

Recipe only; no image is built in this block. The edge root filesystem
is a read-only dm-verity image booted as a Unified Kernel Image (UKI);
all writable state is RAM tmpfs (cloud-init), so the disk holds no
secrets and no mutable state worth stealing.

## Build pipeline (apply-gate, reproducible)

1. Base: minimal Debian/Ubuntu cloud image pinned by digest, mirrored
   internally; Cosign signature + SBOM verified before use (mirror gate).
2. Install only: kernel, systemd, nftables, Caddy (pinned version,
   Go >= 1.24 for X25519MLKEM768), `rout-fetch`, `rout-activate`.
   No SSH server package at all (zero-SSH by absence, not just mask).
3. `systemd-repart` / `mkosi` produces: ESP + verity root + verity hash
   partition. `veritysetup format` root hash recorded in the release
   manifest (ROUTMF03 targets) — hash is signed, never trusted from disk.
4. `systemd-ukify` builds the UKI: kernel + initrd + cmdline + os-release,
   signed with the owner hardware key (Secure Boot db). PCR policy via
   `systemd-measure` / pcrsig for measured boot where vTPM exists
   (Infomaniak vTPM is support-reported, UNVERIFIED until staging test —
   never claimed as proven).
5. Kernel cmdline hardening (KSPP): `lockdown=confidentiality
   slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1
   randomize_kstack_offset=on vsyscall=none debugfs=off
   module.sig_enforce=1` plus `root=/dev/mapper/root ro
   systemd.verity_root_data=... systemd.verity_root_hash=<signed hash>`.
6. Image uploaded to Glance by NAME (tofu data lookup); old generations
   retained for rollback until sentinel PASS on the new generation.

## Failure behaviour

- Verity mismatch = kernel refuses to mount root = node does not boot
  (fail-closed), previous generation image remains the rollback.
- No swap partition exists in the image; cloud-init `swapoff -a` is
  defence in depth, not the mechanism.

`build-uki.sh` is a dry-run skeleton: it prints the exact steps and
fails closed (BLOCKED) without the pinned toolchain; it never downloads
anything.
