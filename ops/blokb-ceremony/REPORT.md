# Report — Blok B track 2 (ROUT / Delplanche)

## Built
`rout-ceremony-vss` crate + 2-of-3 multi-vendor hybrid root spec +
runbook. Feldman VSS over Ristretto255: seed in exact 16-byte limbs,
commitments `C_j = a_j·G`, `verify_share` (one share, zero
reconstruction), `verify_set` (dealer binding), `combine_verified`
(forged share aborts reconstruction). Transcript canonical encoding
+ SHA-256 digest + hybrid Ed25519 AND ML-DSA-65 verification (real
fips204 ML-DSA-65, real ed25519-dalek verify_strict; fake seeded
keys in tests). Root policy validator: 2-of-3 shape, daily 90–180 d,
timestamp ≤30 d, root ≤366 d, no cross-role key reuse, monotone
revocation, rotation needs threshold of old AND new.

## Evidence (local, offline, 2026-12-30)
```
cargo test --offline --release
cases=1200 shares_verified=4400 forgeries_rejected=3600
feldman: 3 passed (1200 random dealings across (2,3)(2,5)(3,5)(3,3),
  seed 16/32/64 B; per case: every share verifies alone, bit-flip /
  x-swap / foreign-dealing forgeries rejected, first/last/all
  k-subsets reconstruct exact, poisoned combine aborts;
  dealer-inconsistency + tampered commitment caught;
  malformed/threshold/non-canonical rejected)
transcript_policy: 2 passed (hybrid AND: Ed-only and ML-DSA-only
  forgeries rejected, wrong-custodian, duplicate signer counts once,
  tampered transcript invalidates all; policy windows/rotation/
  revocation matrix)
cargo clippy --offline --release --all-targets: clean after fixes
```
Deps exact-pinned, from local cargo cache: curve25519-dalek 4.1.3,
ed25519-dalek 2.2.0, fips204 0.5.2 (ml-dsa-65), sha2 0.10.9,
zeroize 1.8.2. Cargo.lock committed with the crate.

## Honest gaps / NOT claimed
- Pedersen (hiding) VSS: specified as upgrade, not implemented.
  Feldman C0 is a public limb image; high-entropy seed only.
- ML-DSA-65 in stock TKey/Nitrokey 3 hardware: does not exist
  today. Spec splits custody (Ed25519 on-token; ML-DSA seed
  VSS-shared/air-gapped, TKey app = UNVERIFIED roadmap gate).
- No constant-time proof, no Kani/dudect on this crate yet; scalar
  ops are dalek's. No independent second implementation cross-check
  (Python Ristretto not written); the 1,200-case suite is one
  implementation testing itself plus algebraic forgery checks.
- No real ceremony, no real keys, no hardware touched. CI on the
  Draft PR is whatever GitHub reports; local evidence above is the
  claim.
- Transcript/root-metadata canonical bytes for root rotations are
  policy-validated here; wiring them into the transparency log /
  TUF repository layout is future work, not done.

## Blok B verify addendum (2026-12-30, Track C)
Independent re-verification found and fixed three Feldman holes:
empty commitment set verified vacuously, `k=1` dealt share==seed,
and a zero coefficient (identity commitment) silently lowered the
threshold. `verify_share` now validates shape (k>=2, limbs 1/2/4,
exact row lengths), rejects identity commitments
(`DegenerateCommitment`), evaluates every limb before deciding
(no first-limb timing exit), and `deal` refuses degenerate
dealings and zeroizes coefficients. Regression test
`degenerate_and_empty_commitments_rejected`.
- Python cross-check (second implementation: pure-Python scalar
  math + libsodium Ristretto255, no dalek code):
  `feldman_vectors 10000 | feldman_python_verify.py` ->
  cases=10000 shares=36668 forgeries_rejected=10000
  reconstructions=20000 PASS, byte-for-byte commitments/shares.
- Kani 0.68: 2/2 harnesses SUCCESSFUL (shape + deal-parameter
  validators, exact acceptance). Ristretto arithmetic is dalek's
  and deliberately not in CBMC scope; covered by the Python check.
- dudect (`examples/dudect_verify.rs`, statistical not proof):
  valid/forged-first/forged-last means 3.12/3.26/3.00 ms,
  Welch t forged-first-vs-last 1.98, valid-vs-forged -1.06 (< 4.5).
- `spec/FASE0-DRAAIBOEK.md`: Fase 0 ceremony + gen60/61a/61b/62
  gate chain. Design only; production gen59 frozen, owner GO per
  step, nothing executed.

## Bech32m / steel plate addendum (2026-12-30, Taak 3)
Fix: the steel share encoding is two BIP350 Bech32m chunks of
76 chars each (`ROUTA1...` / `ROUTB1...`, own HRP/index/checksum
per chunk, uppercase encoder output), replacing a single
138-char string that sits outside the BIP173/BIP350 90-char
limit for guaranteed up-to-4-error detection. 40-byte payload
per chunk (version, x, chunk byte, shape byte, 4-byte dealing
tag, one limb scalar), no padding bits, no new dependency.
Encoder refuses unverified shares and non-32-byte seeds;
acceptance gate is `decode_and_verify` (decode + tag + Feldman).
Plate geometry recomputed at 3 mm stamps, pitch 3.3-3.5 mm,
glyph width <= 2.2 mm, >= 8 mm edge-margin criterion:
**150x90x3 mm chosen** (edge margin 12.85/11.00/9.15 mm at
pitch 3.3/3.4/3.5), **140x80x3 mm rejected** (7.85/6.00/4.15 mm).
Layout, exact coordinates and order advice (4 blanks, blanks
only, nothing ordered): `spec/STEEL-PLATE.md`; geometry numbers
asserted in unit tests in `share_encoding.rs`.
Evidence (local, offline):
```
cargo test --offline --release: 12 passed (2 unit + 4 feldman
  + 4 share_encoding + 2 transcript_policy)
share_encoding: independent Python BIP350 reference vector
  (incl. BIP173-constant rejection); roundtrip cases=300
  chunks=600 len_each=76 (upper/lower/B-then-A/reconstruct);
  typo cases rejected: 1-char exhaustive=5320 2-char=8000
  3-char=8000 4-char=8000 (both halves), plus exhaustive
  adjacent transpositions and insertion/deletion per position;
  forged/mixed/duplicate/foreign halves rejected
cargo clippy --offline --release --all-targets -- -D warnings: clean
```
Honest limits: 2-4 char typo evidence is a deterministic sample
plus the BIP350 guarantee at 76 <= 90 chars, not an exhaustive
proof; glyph width <= 2.2 mm is an assumption to verify on
scrap with the real stamp set; no plate ordered, stamped or
fire-tested; the 4-byte dealing tag is a mix-up guard, the
Feldman verification is the acceptance boundary.
