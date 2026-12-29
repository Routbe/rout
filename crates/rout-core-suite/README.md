# rout-core-suite

ROUT core suite — MPL-2.0, Sans-IO, `no_std` + alloc,
`forbid(unsafe_code)`. Attribution: ROUT / Delplanche.

Four isolated building blocks, each with its guarantees and its
limits stated in its module docs:

| Module | What | Proof |
|---|---|---|
| `gf256` + `shamir` + `encoding` + `recovery` | Constant-time GF(256) Shamir k-of-n (branchless, no lookup tables), checksummed Crockford-base32 human shares, Argon2id passphrase wrap (RFC 9106 profile, OWASP floor enforced) | Exhaustive typo test (every position × every alternative character), k−1 ambiguity construction, property tests, Kani, dudect with leaky canary |
| `ledger` + `envelope` | ZK E2EE delivery ledger: canonical binary header with no sender/recipient identity fields, PADME length buckets, hybrid X25519 + ML-KEM-768 → HKDF → XChaCha20-Poly1305 with transcript AAD, 7-day retention ring | Same-bucket indistinguishability (identical wire length/header), per-leg tamper tests, small-order key rejection, Kani PADME bounds, fuzz framing |
| `pdfsign` | Sovereign Sign PDF ByteRange anti-shadow structural verifier: Hide / Replace / Hide-and-Replace, overlapping ranges, trailing incremental updates, unsigned annotations/AcroForm | Attack-shape unit tests, Kani over symbolic range arithmetic, fuzz with coverage invariants |
| `quota` + `quota_blind` | Unlinkable anti-abuse quota: RFC 9474 blind-RSA tokens (RSABSSA-SHA384-PSS-Randomized), issuance quota, nullifier spend ledger, double-spend slashing, no identity on the spend side | End-to-end blind issue/spend/double-spend, issuer-view unlinkability assertions, known-answer nullifier vector, Kani state transitions |

## Feature split (verification boundary)

- **default** — pure policy/state/parser code. This is what Kani
  proves symbolically and cargo-fuzz exercises.
- **`primitives`** — audited crates only: Argon2id,
  XChaCha20-Poly1305, HKDF/SHA-256, X25519 (dalek), ML-KEM-768
  (RustCrypto). No hand-rolled primitive cryptography.
- **`quota-blind`** — RFC 9474 blind RSA adapter. std-only because
  `blind-rsa-signatures` is; the state machine itself is `no_std`.
  Upstream is not independently audited: this is a CI-proven seam,
  not a production issuer.

Randomness is always caller-supplied uniform bytes (Sans-IO): the
core never calls an OS RNG. Each API documents exactly what it
needs; reused or biased bytes void the guarantees.

## Honest limits (v1)

- `pdfsign` is the structural gate before CMS verification; it
  does not parse the full PDF object graph, does not verify CMS,
  and rejects multi-signature documents fail-closed.
- Constant-time is branchless-by-construction plus a dudect
  empirical gate, not a formal ct proof.
- Slashing burns the token/nullifier; there is no identity to
  slash on the spend side, by design.
- Nothing here is wired into production. Wiring is a separate,
  explicitly approved step per module.

## Verify

```sh
cargo test --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo build --release --features primitives --target wasm32-unknown-unknown
cargo kani --lib
cargo +nightly fuzz run fuzz_pdf_sign -- -max_total_time=60
cargo run --release --example dudect_shamir -- --leaky-canary  # must exit 2
cargo run --release --example dudect_shamir                    # must exit 0
```

Licence: MPL-2.0 (see `LICENSE-MPL-2.0.txt`).
