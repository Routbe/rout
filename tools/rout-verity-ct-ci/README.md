# rout-verity-ct-ci — reproducible dm-verity image + Valgrind/ctgrind CI

ROUT / Delplanche. Draft-only CI proof track (2026-12-30).
Production gen59 is frozen: nothing here deploys, merges, or
wires into rout.be. This closes the two honest BLOCKED items
left by the edge TCB draft (#381), where `mkfs.erofs`,
`mksquashfs`, `veritysetup`, `valgrind` and ctgrind were absent
on the local machine and only pure-Rust validation ran.

## Job 1: verity-image (`verity/build-image.sh`)

Real tools in GitHub Actions (ubuntu-24.04): `mkfs.erofs`
(erofs-utils), `mksquashfs` (squashfs-tools), `veritysetup`
(cryptsetup-bin), `qemu-img` (qemu-utils).

- Deterministic fixture rootfs (fixed content, mtimes, modes,
  symlink), built **twice** from independently recreated trees
  with different creation order.
- erofs and squashfs images with fixed UUID/timestamp flags
  (probed from `--help` and printed, never assumed), zero-padded
  to the 4096 dm-verity block size.
- `veritysetup format` (sha256, fixed salt/UUID, 4096/4096)
  per image; **double-build 0-byte reproducibility** asserted
  with `cmp` on data image, hash tree, combined image and the
  root-hash manifest.
- `veritysetup verify` PASS per image; negatives must FAIL:
  flipped data byte, flipped hash-tree byte, wrong root hash.
- `fsck.erofs` / `unsquashfs -stat/-ll` inspection.
- `qemu-img` raw → qcow2 → raw roundtrip, byte-identical,
  with `qemu-img check` and JSON info.
- No mount and no device-mapper activation: verify is offline.

## Job 2: ct-valgrind (`ct/run-ct.sh` + `ct-harness/`)

- **ctgrind honesty:** there is no packaged `ctgrind` binary in
  Ubuntu (the job prints `apt-cache policy ctgrind`). ctgrind
  is a technique — Valgrind memcheck with secret inputs marked
  undefined via `VALGRIND_MAKE_MEM_UNDEFINED` client requests —
  and `ct-harness` issues those requests directly, so the run
  is the real method. A deliberately leaky canary (branch +
  secret-indexed load) must be flagged by memcheck
  (exit 99, "Conditional jump or move depends on
  uninitialised"), proving the gate can fail.
- Secret-dependent paths under undefined tracking, per
  operation: subtle `ct_eq`/conditional select, Feldman
  ristretto scalar verify shape, X25519 shared secret,
  ML-KEM-768 decapsulation + implicit rejection,
  ChaCha20-Poly1305 envelope AEAD, SHA-256 transcript compare.
  Only the final verdict byte per operation is declassified
  (marked defined) before branching or printing — that single
  bit is the intended output. Classified gate: subtle/feldman/
  x25519/sha256/mlkem must be 0-error clean; aead allows
  exactly one conditional context (the tag-verdict
  declassification inside `decrypt_inout_detached`).
  ML-KEM taints only the secret ranges of the expanded key
  (`dk_pke` + `z`); tainting the seed over-taints the public
  matrix seed rho and flags public rejection sampling in
  keygen (5706 findings, all in `DecryptionKey::generate`,
  CI run 52846617757) — keygen constant-time is therefore
  **not** claimed by this method; decapsulation is.
- **Memory safety:** Valgrind memcheck (`--leak-check=full`,
  definite/indirect leaks are errors, `--error-exitcode=99`)
  on the real kernels, fetched at pinned Draft heads and
  asserted exact before running (a moved head fails closed):
  Feldman-VSS #371 `a8d57dea…`, ROUT-POLICY-V2 #369
  `a72be049…`, edge TCB #381 `7c9862d1…`, and the PQ-envelope
  `crates/rout-crypto-core` on this branch's base
  (`apex-hndl-envelope selftest`).
- dudect timing gates run natively (Feldman `dudect_verify`,
  crypto-core `dudect_ct` plus its `--leaky-canary` negative):
  statistical evidence on a noisy runner, not a proof.
- Zeroize-ASM: `scripts/zeroize_asm.py` disassembles
  `rout_ct_wipe` (harness) and `rout_edge_wipe` (#381) in the
  release binaries and asserts the wipe stores survived.

## Limits, stated plainly

- The ct-harness exercises the same primitives and shapes as
  the kernels; it is not a whole-program taint proof of the
  Draft crates. The Draft crates themselves run under memcheck
  for memory safety, and their own dudect gates cover timing
  statistically.
- Fixture keys, salt and UUIDs are fixed TEST values.
- Reproducibility is proven for the pinned runner/toolchain
  double-build; cross-distribution byte identity is not claimed.
