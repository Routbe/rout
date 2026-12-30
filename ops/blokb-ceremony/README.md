# Blok B track 2 — Feldman VSS + 2-of-3 hybrid root (ROUT / Delplanche)

Ceremony-kit upgrade, 2026-12-30. Isolated Draft; production gen59
frozen, 0 live mutations, PQ-day PRs untouched. Fake keys only.

- `crates/rout-ceremony-vss/` — Feldman VSS over Ristretto255
  (per-share zero-reconstruction verification, dealer binding,
  forged-share rejection), hybrid Ed25519+ML-DSA-65 AND transcript
  signatures, TUF-style 2-of-3 root policy validation (daily key
  90–180 d, timestamp ≤30 d, monotone revocation, old+new threshold
  rotation), two-chunk BIP350 Bech32m steel-plate share encoding
  (76 + 76 chars, never one 138-char string). Sans-IO,
  `forbid(unsafe_code)`, exact-pinned deps.
- `spec/SPEC-2OF3-ROOT.md` — TKey / Nitrokey 3 / steel seed design,
  honest ML-DSA hardware limit, rotation/revocation, fire drills.
- `spec/STEEL-PLATE.md` — Bech32m chunk format, 150x90x3 mm
  plate geometry (140x80x3 rejected on edge margin), order advice.
- `spec/CEREMONY-RUNBOOK.md` — checklist + abort conditions.
- `REPORT.md` — test evidence and honest gaps.

Why Feldman over the existing GF(256) Shamir + hash commitments:
hash commitments bind a share to what the dealer published but do
not prove all shares lie on one polynomial. Feldman commitments
`C_j = a_j·G` prove exactly that, per share, without reconstruction.

Run: `cargo test --offline --release` in the crate directory.
