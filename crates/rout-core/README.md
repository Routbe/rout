# rout-core (skeleton, ADR-000)

Sans-IO core for ROUT, MPL-2.0, destined for the ADR-000
`rout-core` repository (Sans-IO + UniFFI). This skeleton lives in
the monorepo until the repo cut (after #326/#325); nothing in
production calls it yet, and it changes no live behaviour.

## Sans-IO contract

No network, filesystem, clock, environment or RNG access in core
logic: `no_std` + `alloc`, `#![forbid(unsafe_code)]`, inputs and
outputs are values. CI proves it three ways: the wasm32 build
(no OS surface), a grep gate for `std::`/IO APIs in `src/`, and
the dependency set (three primitive crates + zeroize/subtle).

## Real vs stub

Real, test-proven:

- KR2 suite s1 wire format (`src/kr2_s1.rs`): AES-256-GCM-SIV +
  CMT-4 committing tag, HKDF-SHA256, free-form/context AAD,
  PADME/fixed framing, strict canonical base64. Bit-identical on
  100% (5/5) of the shared KR2-S1 golden vectors
  (`ci/keyring-vectors.json`, byte-identical copy of the #345
  file, SHA-256 `cbf92676…c671` pinned in the test) — AAD, framed
  plaintext, base ciphertext, commitment, wire value and iv.
- RFC 6962 inclusion *and* consistency proof verification
  (`src/inclusion.rs`) with exact proof-length/index/node-count
  bounds; consistency is checked exhaustively for every
  1 <= m < n <= 32 against an independent SUBPROOF builder, plus
  split-view (same size, other root) and rollback negatives.
- C2SP tlog checkpoint verification: strict signed-note parsing
  over the exact signed bytes (extensions included), Ed25519
  strict log signature (type 0x01), timestamped witness
  cosignatures (type 0x04, `cosignature/v1`), multi-witness
  quorum over distinct configured witnesses with injected time
  and freshness policy, and transition verification against a
  previously verified checkpoint. Vectors are OpenSSL-generated
  (test-only keys) and anchored on the official RFC 8032 TEST 2
  vector. Log/witness keys — hardware witness public keys
  included — are injectable only; no trust anchor, origin or
  clock is compiled in.

Not here yet (absent, never a fake PASS):

- UniFFI bindings, nonce generation (broker/caller owns
  randomness; deterministic seal is conformance/broker-internal).

Production rule unchanged from the KR2-S1 spec: real-material
seal/open only inside the Rust Key-Broker on hardware AES.
