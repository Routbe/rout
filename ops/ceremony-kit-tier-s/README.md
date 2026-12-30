# Ceremony kit Tier-S (ROUT / Delplanche)

Deepening 6, companion to the #360 ceremony track. Independent
verification tooling for the air-gapped PQ ceremony: everything
here runs offline, with fake keys/secrets only in tests. Nothing
here generates, holds, or asks for real key material.

Hard frame: gen59 frozen, 0 deploy/merge/live/token. Isolated
Draft path `ops/ceremony-kit-tier-s/` only.

## Pieces

- `shamir_py.py` — zero-dependency Python GF(256) Shamir written
  from the field definition (log/exp tables, generator 0x03), a
  deliberately different code path from the Rust engine's
  branchless multiply. Same share layout as rout-core-suite (#361),
  RCS1 human encoding mirror, and per-share salted SHA-256
  commitments under a Merkle root: **one share verifies offline
  against the published root without reconstructing** and without
  holding any other share. Honest limit: hash commitments bind a
  share to what the dealer published; they do not prove all shares
  lie on one polynomial (that needs k shares or homomorphic VSS).
- `rust-helper/` — stdin/stdout bridge to the real
  `rout-core-suite` Shamir/encoding (vendored copy, see
  `security/redteam-tier-s/vendor/PROVENANCE.md`).
- `cross_verify.py` — 10,000 seeded-random fake secrets across
  edge lengths (1–100 bytes), edge bytes (all-0x00, all-0xff,
  alternating), and k/n shapes including (1,1), (1,5), (5,5),
  (2,255), (10,20): Python split == Rust split bit-identical,
  random k-subsets reconstruct in both, every k-subset for small
  n periodically, RCS1 encodings identical, negatives (k−1,
  duplicate x, corrupted over-threshold) refused by both, and
  commitment offline-verify + tamper checks.
- `verify_iso.py` — deterministic, fail-closed Live ISO / USB
  verifier: pinned OpenPGP fingerprint (imported key must match
  the pin exactly, detached signature must emit VALIDSIG with the
  pinned fingerprint; BADSIG/ERRSIG/expired/revoked/missing are
  failures), exact one-line `.sha256` matching the ISO basename,
  symlinks refused; USB tree mode with sorted manifest, exact set
  equality, no symlinks/traversal/duplicates/extras. Deterministic
  JSON output (sorted keys, no timestamps), exit 0 PASS / 1 FAIL.

## Result (2026-12-30, local, offline)

```
cases=10000 splits_bit_identical=10000 rust_combines=10000
encodes_identical=10000 subsets_checked=10931
negatives_both_refuse=696 commitment_offline_checks=45918
CROSS-VERIFY PASS
python3 -m unittest discover -s tests   # 17 tests OK
```

## Run

```sh
cargo build --offline --manifest-path rust-helper/Cargo.toml
python3 cross_verify.py rust-helper/target/debug/rout-ceremony-rust-helper 10000
python3 -m unittest discover -s tests -v
python3 verify_iso.py iso live.iso live.iso.sha256 live.iso.sig pinned.asc <FINGERPRINT>
python3 verify_iso.py manifest /path/to/usb > manifest.sha256
python3 verify_iso.py tree /path/to/usb manifest.sha256
```

Ceremony-day note: the pinned fingerprint and key file come from
the owner's offline records, never from the medium being verified.
This kit verifies; it does not decide trust.
