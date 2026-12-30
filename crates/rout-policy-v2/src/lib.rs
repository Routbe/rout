//! ROUT-POLICY-V2 — hybrid-signed account policy. ROUT / Delplanche.
//!
//! Trust model: web frontend, database and network are *untrusted*
//! (compromised-tier assumption, modelled in `formal/rout-policy/`).
//! Security-relevant policy (mail BCC destination, PGP fingerprint,
//! Native-Only Lock, WebAuthn/COSE credential binding) exists only inside a
//! canonical binary object that is valid iff **both** signatures verify:
//! Ed25519 (`verify_strict`) **AND** ML-DSA-65 (FIPS 204, context-bound).
//! There is no single-signature, OR, or V1 downgrade path: the wire format
//! has fixed-size slots for both signatures and a fixed algorithm pair, so a
//! stripped/downgraded object is unparseable, not merely unverified.
//!
//! Acceptance additionally requires a monotone `policy_epoch`
//! (anti-rollback), a hash-chain anchor, and an RFC 6962 / C2SP
//! transparency-checkpoint binding (monotone tree size; growth only with a
//! valid consistency proof). Parser and decision logic are zero-allocation:
//! borrowed slices and fixed-size arrays only. `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]

pub mod checkpoint;
pub mod cose;
pub mod policy;

#[cfg(kani)]
mod kani_harnesses;
