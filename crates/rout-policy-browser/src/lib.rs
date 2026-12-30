//! ROUT-POLICY-V1 + browser-armour reference implementation.
//! ROUT / Delplanche.
//!
//! Trust model: the database and the web frontend are *untrusted*. Security
//! relevant account policy (mail BCC target, PGP key fingerprint, Native-Only
//! Lock) exists only inside a canonical binary object signed with a pinned
//! Ed25519 key, accepted through a monotone-epoch anti-rollback store and
//! anchored in a hash-chained transparency record. Anything a compromised
//! DB/web tier proposes that is not in the accepted signed policy is ignored
//! or rejected — never merged in.
#![forbid(unsafe_code)]

pub mod browser;
pub mod policy;

#[cfg(kani)]
mod kani_harnesses;
