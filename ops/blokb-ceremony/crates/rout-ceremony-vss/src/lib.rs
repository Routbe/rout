//! ROUT / Delplanche ceremony kit upgrade (Blok B track 2).
//!
//! Feldman VSS over Ristretto255 with per-share zero-reconstruction
//! verification, hybrid Ed25519+ML-DSA-65 AND transcript signatures,
//! two-chunk BIP350 Bech32m steel-plate share encoding,
//! and TUF-style 2-of-3 root policy validation. Sans-IO: randomness,
//! clocks, and storage belong to the caller. Fake keys only in tests;
//! nothing here generates or holds real key material.
//!
//! Production frame: gen59 frozen, isolated Draft only, no live
//! mutation. See `spec/SPEC-2OF3-ROOT.md` for the ceremony design and
//! honest hardware limits (stock tokens do not do ML-DSA-65 today).

#![forbid(unsafe_code)]

pub mod feldman;
#[cfg(kani)]
mod kani_harnesses;
pub mod root_policy;
pub mod share_encoding;
pub mod transcript;
pub mod tuf_root;
