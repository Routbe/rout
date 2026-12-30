//! ROUT core suite — MPL-2.0, Sans-IO, `no_std` + alloc,
//! `forbid(unsafe_code)`.
//!
//! Isolated building blocks for the ROUT sovereign identity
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
//! - Sovereign Sign: [`pdfsign`] ByteRange anti-shadow gate,
//!   [`pdfxref`] real xref-table/xref-stream/object-stream
//!   parser with limits and byte-span accounting, [`pdfdiff`]
//!   incremental object-diff anti-shadow classification,
//!   [`der`] strict ASN.1 DER reader, [`cms`] CMS SignedData +
//!   ESSCertIDv2 + RFC 3161 timestamp-token verification.
//! - [`quota`] + `voprf` + `quota_voprf` (feature `voprf`):
//!   unlinkable anti-abuse quota — own RFC 9497 VOPRF
//!   (ristretto255-SHA512, official test vectors), issuance
//!   quota and nullifier spend ledger with double-spend
//!   slashing, no identity on the spend side. (Replaces the
//!   blind-RSA adapter; no RSA remains in the crate.)
//!
//! Feature split (verification boundary): default is pure
//! policy/state/parser code that Kani proves and cargo-fuzz
//! exercises; `primitives` adds the audited crypto crates;
//! `voprf` adds curve25519-dalek group arithmetic under the own
//! RFC 9497 protocol implementation. Randomness is always
//! caller-supplied uniform bytes — the core never calls an OS
//! RNG.
//!
//! Attribution: ROUT / Delplanche.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cms;
pub mod der;
pub mod encoding;
#[cfg(feature = "primitives")]
pub mod envelope;
pub mod gf256;
pub mod ledger;
pub mod pdfdiff;
pub mod pdfsign;
pub mod pdfxref;
pub mod quota;
#[cfg(feature = "voprf")]
pub mod quota_voprf;
#[cfg(feature = "primitives")]
pub mod recovery;
pub mod shamir;
#[cfg(feature = "voprf")]
pub mod voprf;

#[cfg(kani)]
mod kani_harnesses;
