# Track B edge TCB — report 2026-12-30

Local: `~/workspace/tier-sss-20261230/edge/` (24 files, 3242 LOC Rust).
Repo path (Draft PR): `tools/rout-edge-tcb/` + `.github/workflows/edge-tcb.yml`.
Production gen59 frozen: 0 deploys, 0 merges, 0 live mutations.

## Exact counts (local, this machine)

- Tests: 9/9 integration tests pass (`cargo test --offline --frozen`).
- Kani: 12/12 harnesses verified, 0 failures
  (quorum full input space, erofs 128B + squashfs 96B symbolic
  superblocks, verity levels, fetch host/segment, glance uuid,
  checkpoint decimal, b64, hex, wipe, fs-type, short-frame refusal).
- Fuzz: 2,000,000 iterations, 8 parsers x 250,000, 0 panics;
  accepted 273,577 / refused 1,726,423; seed 0x524f555445444745;
  347,566 exec/s release. Per parser accepted/refused:
  erofs 81270/168730, squashfs 82154/167846, glance 4210/245790,
  checkpoint 25264/224736, verity_sb 5586/244414,
  routmf03 63755/186245, fetch_url 9575/240425, fetch_head 1763/248237.
- Pipeline e2e: fixture (TEST keys) -> Glance record -> Python vs
  Rust dm-verity root identical
  (f62a9770f1ead6ba8af22064688cd405bc0d46cc60733bb4776735895927c569)
  -> fetch gate -> activate 8/8 ACCEPT; tampered image 6/8 REFUSED;
  epoch rollback 7/8 REFUSED.
- ROUTMF03 2-of-3: all 3 choose-2 combos + 3-of-3 verify with real
  Ed25519+ML-DSA-65; 1-of-3 refuses at parse; present-but-invalid
  signer poisons whole manifest; trailing byte refuses.
- Witness: 2-of-3 Sigsum-style cosignatures + C2SP log signature
  verify; 1-of-3, bad cosig, stale timestamp, rollback, unknown
  signer all refuse.
- Cargo.lock: 30 packages incl. this crate; exact pins shared with
  tools/rout-manifest-verify; build `--offline --frozen` clean.
- cargo-auditable: plugin NOT installed locally (BLOCKED);
  .dep-v0 section embedded+verified by scripts/auditable.py
  (30 packages, 7288B JSON -> 1899B zlib); CI runs the real plugin.
- Zeroize ASM: rout_edge_wipe in release binary = 38 instructions,
  9 store-like (volatile movb $0x0 loop), loop branch present.
  ctgrind BLOCKED: no valgrind on this machine; no constant-time
  claim made. CI installs valgrind (ctgrind harness still TODO).

## BLOCKED / not claimed

- mkfs.erofs, mksquashfs, veritysetup, glance, openstack CLIs:
  absent locally. Superblock/hash-tree/Glance validation is the
  pure-Rust implementation + Python crosscheck; CI apt-installs
  erofs-utils/squashfs-tools/cryptsetup-bin. Real mkfs-produced
  image validation is therefore CI-side, not locally proven.
- No mount, no Glance API, no sockets: validation layer only.
- Kani whole-image/whole-frame symbolic: not claimed (CBMC
  unwinding blowups measured and documented in harness comments);
  fuzz + concrete tests cover those paths.
- Witness pinning/ceremony keys: caller-supplied; fixture uses
  TEST keys only.
