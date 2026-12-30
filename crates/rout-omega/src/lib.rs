//! ROUT Tier-Omega reference engines (Draft-only, zero dependencies).
//!
//! - [`poisson`]: exponential inter-arrival mail jitter with counted
//!   truncation and per-domain decorrelation.
//! - [`dnssec`]: RFC 8901 multi-signer invariants + RPKI sentinel
//!   (pure evaluation, no network I/O, authorises no DNS change).
//! - [`onion`]: optional .onion v3 validation + publication gates.
//! - [`httpsig`]: RFC 9421 signature base + ROUT profile, HMAC-SHA-256
//!   verification; asymmetric algorithms fail closed, never faked.
//! - [`cbor`]: deterministic CBOR + CDDL golden vectors.
//! - [`hash`]: SHA-256/HMAC/SHA3-256 against published vectors.
//!
//! Production gen59 frozen: nothing here is wired into the live system.

#![forbid(unsafe_code)]
// Doc-section lints: error/panic conditions are documented inline at each
// function; the pedantic section-header form adds no information here.
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

pub mod cbor;
pub mod dnssec;
pub mod hash;
pub mod httpsig;
pub mod onion;
pub mod poisson;
