//! rout-core — Sans-IO skeleton for the ADR-000 `rout-core` repo
//! (MPL-2.0, UniFFI boundary later; no bindings in this skeleton).
//!
//! Sans-IO contract: this crate performs **no** network, filesystem,
//! clock, environment or RNG access. Every input arrives as bytes /
//! string slices from the caller and every output is returned as
//! values. That is enforced structurally (`no_std` + `alloc` only,
//! no `std` dependency) and by the CI grep gate in
//! `.github/workflows/rout-core.yml`, and proven by the
//! `wasm32-unknown-unknown` build (no OS surface at all).
//!
//! What is REAL in this skeleton:
//! - [`kr2_s1`]: the KR2 suite-s1 wire format (AES-256-GCM-SIV +
//!   CMT-4 committing tag, HKDF-SHA256 key derivation, free-form and
//!   context AAD, PADME/fixed framing) as specified in
//!   `docs/security/KR2-S1-WIRE-FORMAT.md` (PR #345). Proven
//!   bit-identical against 100% of the shared KR2-S1 golden vectors
//!   (`ci/keyring-vectors.json`, byte-identical copy, SHA-256 pinned
//!   in the test) — the same vectors the Python generator, the
//!   TypeScript conformance core and the Rust Key-Broker reproduce.
//! - [`inclusion`]: RFC 6962 Merkle inclusion *and* consistency
//!   proof verification, strict C2SP tlog checkpoint parsing over
//!   the exact signed bytes, Ed25519-strict log-signature (type
//!   0x01) and witness-cosignature (type 0x04, `cosignature/v1`)
//!   verification, multi-witness quorum counting over distinct
//!   configured witnesses, and split-view / rollback transition
//!   checks against a previously verified checkpoint. Log and
//!   witness keys (hardware witness public keys included) and the
//!   current time are injectable only: no trust anchor and no
//!   clock is compiled into this crate, and a parsed checkpoint
//!   is never trusted until verification returns.
//!
//! What is NOT here yet (absent, never a fake PASS): UniFFI
//! bindings and nonce generation (callers/broker own randomness;
//! the deterministic seal here exists for conformance and for the
//! broker, which draws the nonce — production callers never pick
//! a nonce, per the KR2-S1 spec's hard rule).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod encoding;
pub mod inclusion;
pub mod kr2_s1;
