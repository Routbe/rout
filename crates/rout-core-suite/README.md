# rout-core-suite

ROUT core suite — MPL-2.0, Sans-IO, `no_std` + alloc,
`forbid(unsafe_code)`. Attribution: ROUT / Delplanche.

Isolated building blocks, each with its guarantees and its
limits stated in its module docs:

| Module | What | Proof |
|---|---|---|
| `gf256` + `shamir` + `encoding` + `recovery` | Constant-time GF(256) Shamir k-of-n (branchless, no lookup tables), checksummed Crockford-base32 human shares, Argon2id passphrase wrap (RFC 9106 profile, OWASP floor enforced) | Exhaustive typo test (every position × every alternative character), k−1 ambiguity construction, property tests, Kani, dudect with leaky canary |
| `ledger` + `envelope` | ZK E2EE delivery ledger: canonical binary header with no sender/recipient identity fields, PADME length buckets, hybrid X25519 + ML-KEM-768 → HKDF → XChaCha20-Poly1305 with transcript AAD, 7-day retention ring | Same-bucket indistinguishability (identical wire length/header), per-leg tamper tests, small-order key rejection, Kani PADME bounds, fuzz framing |
| `pdfsign` + `pdfxref` + `pdfdiff` | Sovereign Sign anti-shadow: ByteRange gate (Hide / Replace / Hide-and-Replace), real xref-table/xref-stream/hybrid/object-stream parser with hard limits, per-revision object snapshots, byte-span accounting (orphan bytes reported), incremental object-diff classification (page content, annotations, AcroForm, sig dict, JavaScript, embedded files, optional content, metadata, DSS…) with Strict / AllowDss post-signature policies | Attack-shape fixtures (hide, annotation overlay, JS injection, sig-dict tamper, DSS-only LTV update), zlib vectors, Kani over range/Paeth/number/predictor/class-priority cores, fuzz xref/diff/inflate |
| `der` + `cms` | Strict ASN.1 DER reader (minimal lengths/integers/OIDs, sorted SET OF, canonical times, depth/node limits) + CMS SignedData verification profile: single signer, detached content, contentType/messageDigest binding, signingCertificateV2/ESSCertIDv2 cert binding, RFC 3161 timestamp-token imprint binding, PSS/ECDSA/EdDSA/RSA algorithm-parameter profiles, weak digests rejected | DER-constructed CMS fixture with ESS (SHA-384) + timestamp token end-to-end, tamper classes (digest, sid, unsorted attrs, DEFAULT-encoded ESS hash, trailing padding), Kani length/integer/time/OID/SET-order cores, fuzz DER/CMS |
| `quota` + `voprf` + `quota_voprf` | Unlinkable anti-abuse quota over the **own RFC 9497 VOPRF** (ristretto255-SHA512, batched DLEQ proofs; blind-RSA adapter and its dependencies removed entirely): issuance quota, output-derived nullifier spend ledger, double-spend slashing, no identity on the spend side | **Official RFC 9497 Appendix A.1.2 vectors** (key derivation, vectors 1–2, batch vector 3) byte-exact, end-to-end issue/spend/double-spend, issuer-view unlinkability assertions, known-answer nullifier vector, dudect over BlindEvaluate/Finalize (`--features voprf`), Kani state transitions |

## Feature split (verification boundary)

- **default** — pure policy/state/parser code (incl. DER/CMS/PDF
  parsers and the own bounded DEFLATE inflater). This is what
  Kani proves symbolically and cargo-fuzz exercises.
- **`primitives`** — audited crates only: Argon2id,
  XChaCha20-Poly1305, HKDF/SHA-256, X25519 (dalek), ML-KEM-768
  (RustCrypto). No hand-rolled primitive cryptography.
- **`voprf`** — own RFC 9497 protocol implementation over
  curve25519-dalek ristretto255 group arithmetic (constant-time
  scalar multiplication, canonical encodings). Hand-rolling
  field arithmetic would be theatre; the protocol, domain
  separation, DLEQ proofs and serialization strictness are
  ours and pinned by the official vectors.

Randomness is always caller-supplied uniform bytes (Sans-IO): the
core never calls an OS RNG. Each API documents exactly what it
needs; reused or biased bytes void the guarantees.

## Honest limits

- CMS layer verifies structure, digest binding, ESSCertIDv2 and
  timestamp imprint; RSA/ECDSA/EdDSA signature cryptography and
  certification-path validation are the caller's layer, fed the
  exact signed bytes/algorithm/SPKI by `cms::Verified`.
- PDF parser profile: header at offset 0, FlateDecode streams
  only (other filters fail closed), encrypted PDFs rejected,
  indirect `/Length` resolved only against earlier objects,
  multi-signature ByteRange gate still fail-closed in
  `pdfsign` (the diff layer itself is multi-revision).
- Constant-time is branchless/dalek construction plus a dudect
  empirical gate, not a formal ct proof. The CI dudect job runs
  the default-feature example (workflow lives outside this
  crate); the VOPRF dudect section runs locally with
  `--features voprf`.
- Kani proves the pure cores (25 harnesses), not whole-document
  parsing or group arithmetic; those are fuzz/vector covered.
  New fuzz targets (`fuzz_der_cms`, `fuzz_pdf_xref`,
  `fuzz_pdf_diff`, `fuzz_inflate`) build in CI; the CI fuzz job's
  explicit run list still names the original four targets
  (workflow outside this crate's paths), with `fuzz_pdf_sign`
  extended to drive the xref/diff layers.
- Slashing burns the token/nullifier; there is no identity to
  slash on the spend side, by design. The VOPRF spend verifier
  holds the key and must be rate-limited (key-oracle).
- Nothing here is wired into production. Wiring is a separate,
  explicitly approved step per module.

## Verify

```sh
cargo test --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo build --release --features primitives,voprf --target wasm32-unknown-unknown
cargo kani --lib
cargo +nightly fuzz run fuzz_pdf_sign -- -max_total_time=60
cargo +nightly fuzz run fuzz_der_cms -- -max_total_time=60
cargo run --release --example dudect_shamir -- --leaky-canary  # must exit 2
cargo run --release --example dudect_shamir                    # must exit 0
cargo run --release --features voprf --example dudect_shamir   # incl. VOPRF classes
```

Licence: MPL-2.0 (see `LICENSE-MPL-2.0.txt`).
