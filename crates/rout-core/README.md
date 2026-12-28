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
the dependency set (two primitive crates + zeroize/subtle).

## Real vs stub

Real, test-proven:

- KR2 suite s1 wire format (`src/kr2_s1.rs`): AES-256-GCM-SIV +
  CMT-4 committing tag, HKDF-SHA256, free-form/context AAD,
  PADME/fixed framing, strict canonical base64. Bit-identical on
  100% (5/5) of the shared KR2-S1 golden vectors
  (`ci/keyring-vectors.json`, byte-identical copy of the #345
  file, SHA-256 `cbf92676…c671` pinned in the test) — AAD, framed
  plaintext, base ciphertext, commitment, wire value and iv.
- RFC 6962 inclusion-proof verification (`src/inclusion.rs`)
  with exact proof-length/index bounds, against an independently
  computed tree; C2SP checkpoint text parsing (strict).

Stub, fail-closed (`Err`, never a fake PASS):

- Checkpoint signature verification and consistency proofs
  (`SignatureVerificationNotImplemented` /
  `ConsistencyNotImplemented`) until the Sigsum/C2SP witness and
  key policy is settled.
- UniFFI bindings, nonce generation (broker/caller owns
  randomness; deterministic seal is conformance/broker-internal).

Production rule unchanged from the KR2-S1 spec: real-material
seal/open only inside the Rust Key-Broker on hardware AES.
