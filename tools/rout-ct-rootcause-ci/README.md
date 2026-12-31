# Track2 ctgrind root-cause — XChaCha20-Poly1305 & ML-DSA-65

ROUT / Delplanche. Draft-only, gen59 frozen, 0 merges / 0 deploys /
0 live changes. TEST keys only, v0-software, hardware_claim=false.

Draft #391 flagged XChaCha20-Poly1305 (1 error / 2 lines) and
ML-DSA-65 fips204 0.4.6 (31110 errors / 120 lines) under the
ctgrind method (Valgrind memcheck undefined-value tracking), but
suppressed the stack traces. This track isolates each flag to an
instruction/function and classifies it:

- **real leak** — secret-dependent branch/address beyond any
  public verdict, fixed or ratcheted with an exact stack;
- **public verdict / rejection abort** — the accept/reject bit
  (AEAD tag verify) or ML-DSA Fiat-Shamir-with-aborts iteration
  count, which the API/design intentionally reveals;
- **public-data over-taint** — rho / c_tilde / hint encoding,
  values that are in the public key or signature;
- **SIMD artefact** — flag present only in an autodetect SIMD
  backend, absent in the soft backend (or vice versa).

Method: split units (seal vs open vs open-tampered; keygen vs
deserialize vs sign), correct taint ranges (ML-DSA sk: rho/tr
public, K/s1/s2/t0 secret), fips204 0.4.6 vs 0.5.2 A/B in one
binary with byte-identical-output equivalence check, soft vs
autodetect vs x86-64-v3 builds, unique-stack table per op
(`scripts/parse_vg.py`), raw memcheck logs as CI artefact.

Classification table is filled from the CI stacks of this Draft;
see the PR body / final report for run IDs. No clean claim is
made for any op whose stack table is non-empty.
