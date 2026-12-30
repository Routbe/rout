# rout-edge-tcb — Track B edge TCB (tier-sss, 2026-12-30)

Draft-only. Production gen59 frozen; nothing here is wired
into rout.be, no deploy, no merge without Jona's akkoord.

One fail-closed validation pipeline for an edge image before
activation:

```
rout-fetch URL/head gate (pinned HTTPS allowlist)
  -> Glance image record (strict JSON subset, allowlisted keys,
     raw+bare+private+protected, SHA-256 in properties)
  -> image SHA-256 + size
  -> dm-verity hash-tree root recomputation (salted SHA-256,
     format 1; cross-checked vs independent Python)
  -> erofs XOR squashfs superblock (unknown incompat refuses,
     4096 block, squashfs zstd only, single-device erofs)
  -> ROUTMF03 kind=2 root manifest: 2-of-3 hybrid signers
     (Ed25519 verify_strict AND ML-DSA-65 per signer;
     present-but-invalid poisons the whole manifest)
  -> C2SP checkpoint + Sigsum-style witness cosignatures
     (>=2 of 3 pinned witnesses, distinct, time-windowed,
     log signature verified, no rollback, unknown signer refuses)
  -> rout-activate gate: 8 legs, conjunction only,
     epoch+generation strictly advance
```

## Layout

- `src/verity.rs` dm-verity tree/root/proof + veritysetup superblock
- `src/fsimg.rs` erofs + squashfs superblocks
- `src/glance.rs` Glance record strict parser + policy
- `src/routmf03.rs` 2-of-3 hybrid root frame + quorum
- `src/witness.rs` C2SP checkpoint + Sigsum cosignature quorum
- `src/fetch.rs` rout-fetch URL/redirect/response-head gates
- `src/activate.rs` rout-activate 8-leg decision
- `src/zeroize_buf.rs` secret wipe (zeroize crate, ASM-checked)
- `src/kani_harnesses.rs` Kani proofs (bounded, honest bounds)
- `examples/fuzz_parsers.rs` deterministic mutational fuzz, >=2M
- `examples/make_fixture.rs` TEST-key fixture for pipeline e2e
- `ci/pipeline.sh` local == CI pipeline validation
- `ci/verity_crosscheck.py` independent Python verity root
- `scripts/auditable.py` .dep-v0 embedding + verification
- `scripts/zeroize_asm.py` wipe-symbol disassembly check

## Honest limits

- Validates only: no mount, no Glance/OpenStack API calls, no
  veritysetup execution, no socket code in the fetch gate.
- Local machine has no mkfs.erofs/mksquashfs/veritysetup/
  glance/valgrind/cargo-auditable plugin: those are BLOCKED
  locally and exercised in CI (apt tools + real plugin) or
  reported as blocked (ctgrind). The pure-Rust validators and
  the Python crosscheck are what is proven locally.
- Kani bounds: superblocks symbolic at full size, quorum over
  its full input space; whole-image/whole-frame symbolic
  inputs are not claimed (CBMC OOM at that size, PR #343
  measurement) — fuzz + concrete tests cover those paths.
- Crypto legs reuse the exact pins of tools/rout-manifest-verify
  (ed25519-dalek =2.2.0, fips204 =0.5.2, sha2 =0.10.9,
  subtle =2.6.1); zeroize =1.8.2 is the one addition.
  30 packages in Cargo.lock including this crate.
