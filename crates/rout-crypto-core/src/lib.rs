//! ROUT pure validation core.
//!
//! Policy validation for tokens, sessions, DPoP proofs and the FAPI 2.0
//! client profile, expressed as compile-time type-state machines:
//!
//! - a [`token::AccessToken`] starts `Unverified`; the only way to
//!   [`token::AccessToken<token::Verified>`] is signature verification
//!   plus the claim policy mirrored from `src/lib/oauth/token-policy.ts`;
//! - a [`dpop::DpopProof`] starts `Unverified`, becomes
//!   `SignatureVerified` only through a verifier, and `consume` moves it
//!   into a terminal `Consumed` state — a consumed `jti` cannot be
//!   presented again because the value no longer exists in a usable
//!   state (move semantics, no `Clone`/`Copy` on proofs);
//! - a [`session::Session`] is `Active`, `Revoked` or `Expired`; only
//!   `Active` exposes authorization, and revocation/expiry consume it.
//!
//! Exit-A consolidation modules: [`hash`] (SHA-2/HMAC/HKDF/base64url),
//! [`token_mint`] (mint + stored-hash forms), [`dpop_verify`] (full
//! RFC 9449 parsing/binding; Ed25519 via ed25519-dalek
//! `verify_strict` behind feature `ed25519-verify`), [`opaque`]
//! (RFC 9807 state machine + setup-key derivation), [`prf_kdf`]
//! (WebAuthn-PRF guest/recovery derivation), [`envelope`] (RVE1
//! framing + kind/holder policy) and [`pades_ers`] (RFC 4998 hash
//! trees, strict DER, hybrid PAdES signer policy). KEM/AEAD/OPAQUE
//! engine primitives with an existing audited home stay behind
//! traits; everything around them is owned here.
//!
//! The crate is `no_std` (+ `alloc`), forbids unsafe code, zeroizes
//! secret material on drop and compares secrets/identifiers that must
//! not leak through timing with `subtle` constant-time equality
//! (dudect timing-leak gate in CI: `examples/dudect_ct.rs`). Kani
//! harnesses (`cfg(kani)`) prove the pure predicates over bounded
//! inputs, and the `fuzz/` cargo-fuzz targets differential-test the
//! parsers against independent reference implementations.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod dpop;
pub mod dpop_verify;
pub mod envelope;
pub mod fapi;
pub mod hash;
pub mod opaque;
pub mod pades_ers;
pub mod pkce;
pub mod prf_kdf;
pub mod secret;
pub mod session;
pub mod token;
pub mod token_mint;

/// A signature check supplied by the caller (Ed25519/ES256 in the
/// enclave or server today). Returning `true` is the *only* way a
/// type-state machine in this crate leaves its `Unverified` state, so
/// implementations must be real verifiers, never stubs, in production.
pub trait SignatureVerifier {
    /// Verify `signature` over `message` for the key identified by
    /// `key_id` (thumbprint / kid, opaque to this crate).
    fn verify(&self, key_id: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// Constant-time byte equality for values whose comparison must not
/// leak position-of-first-difference (ath hashes, jkt, redirect URIs
/// are compared byte-for-byte; length itself is not secret here).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

#[cfg(kani)]
mod kani_proofs {
    use super::ct_eq;

    #[kani::proof]
    #[kani::unwind(5)]
    fn ct_eq_is_equality_on_bounded_inputs() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 4] = kani::any();
        assert_eq!(ct_eq(&a, &b), a == b);
    }

    #[kani::proof]
    fn ct_eq_length_mismatch_is_false() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 5] = kani::any();
        assert!(!ct_eq(&a, &b));
    }
}
