//! ROUT core suite — MPL-2.0, Sans-IO, `no_std` + alloc,
//! `forbid(unsafe_code)`.
//!
//! Four isolated building blocks for the ROUT sovereign identity
//! core, each with its guarantees stated in its module docs and
//! its limits stated just as plainly:
//!
//! - [`shamir`] + [`encoding`] + [`recovery`]: constant-time
//!   GF(256) Shamir k-of-n recovery, checksummed human share
//!   encoding (exhaustively typo-tested), Argon2id passphrase wrap.
//! - [`ledger`] + [`envelope`]: ZK E2EE delivery ledger —
//!   canonical binary framing with no sender/recipient identity
//!   fields, PADME length buckets, hybrid X25519 + ML-KEM-768
//!   AEAD envelope, 7-day retention ring.
//! - [`pdfsign`]: Sovereign Sign PDF ByteRange anti-shadow
//!   structural verifier (Hide / Replace / Hide-and-Replace,
//!   trailing annotations and AcroForm).
//! - [`quota`] + [`quota_blind`]: unlinkable anti-abuse quota —
//!   RFC 9474 blind-token issuance quota and nullifier spend
//!   ledger with double-spend slashing, no identity on the spend
//!   side.
//!
//! Feature split (verification boundary): default is pure
//! policy/state/parser code that Kani proves and cargo-fuzz
//! exercises; `primitives` adds the audited crypto crates;
//! `quota-blind` adds the std-only blind-RSA adapter. Randomness
//! is always caller-supplied uniform bytes — the core never calls
//! an OS RNG.
//!
//! Attribution: ROUT / Delplanche.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "quota-blind")]
extern crate std;

pub mod encoding;
#[cfg(feature = "primitives")]
pub mod envelope;
pub mod gf256;
pub mod ledger;
pub mod pdfsign;
pub mod quota;
#[cfg(feature = "quota-blind")]
pub mod quota_blind;
#[cfg(feature = "primitives")]
pub mod recovery;
pub mod shamir;

#[cfg(kani)]
mod kani_harnesses;
