//! DPoP proof validation (RFC 9449) as a type-state machine.
//!
//! Mirrors the claim rules in `src/lib/protocol/dpop.ts`
//! (`DPOP_MAX_AGE_S = 60`, `DPOP_MAX_FUTURE_S = 5`, jti 16..=128,
//! htm/htu/ath binding). Signature verification is the caller's
//! [`SignatureVerifier`]; replay protection is the caller's
//! [`ReplayCache`] (db/0295 in production). The states make the order
//! unrepresentable to get wrong: claims are only checked on a
//! signature-verified proof, and `consume` moves the proof into a
//! terminal state — a consumed jti cannot be presented twice because
//! the usable value no longer exists.

use alloc::string::String;
use core::marker::PhantomData;

use crate::SignatureVerifier;

/// Maximum proof age in seconds (mirror of TS).
pub const DPOP_MAX_AGE_S: i64 = 60;
/// Maximum clock skew into the future in seconds (mirror of TS).
pub const DPOP_MAX_FUTURE_S: i64 = 5;

/// Decoded DPoP claims (JWS decoding is the caller's job).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopClaims {
    /// `jti` — 16..=128 chars, single-use.
    pub jti: String,
    /// `htm` — HTTP method, uppercase.
    pub htm: String,
    /// `htu` — normalized scheme://host/path, no query/fragment.
    pub htu: String,
    /// `iat` — seconds since epoch.
    pub iat: i64,
    /// `ath` — base64url SHA-256 of the access token, when bound.
    pub ath: Option<String>,
}

/// Marker: signature not yet checked.
#[derive(Debug)]
pub struct Unverified;
/// Marker: signature checked; claims not yet bound to the request.
#[derive(Debug)]
pub struct SignatureVerified;
/// Marker: terminal. No API accepts a consumed proof.
#[derive(Debug)]
pub struct Consumed;

/// A DPoP proof in state `S`. Deliberately not `Clone`/`Copy`.
#[derive(Debug)]
pub struct DpopProof<S> {
    claims: DpopClaims,
    jkt: String,
    state: PhantomData<S>,
}

/// DPoP refusal reasons, mirroring the TS `DpopError` union.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpopError {
    /// Structurally malformed claims.
    Malformed,
    /// Signature did not verify.
    SignatureInvalid,
    /// `htm` does not match the request method.
    MethodMismatch,
    /// `htu` does not match any accepted request URL.
    UrlMismatch,
    /// `iat` outside the freshness window.
    Stale,
    /// `ath` does not match the presented access token hash.
    AthMismatch,
    /// `jti` already consumed (replay).
    Replay,
}

/// Replay cache supplied by the caller. `insert_if_absent` must be
/// atomic (unique constraint in production, db/0295): returning
/// `true` means this caller won the single use of the jti.
pub trait ReplayCache {
    /// Atomically record `jti` (scoped by `jkt`); `false` = replay.
    fn insert_if_absent(&mut self, jkt: &str, jti: &str, iat: i64) -> bool;
}

/// Pure freshness window: `iat` at most 5 s in the future and at most
/// 60 s old. Overflow-safe for extreme inputs.
pub fn iat_fresh(iat: i64, now_seconds: i64) -> bool {
    match (now_seconds.checked_sub(iat), iat.checked_sub(now_seconds)) {
        (Some(age), Some(future)) => age <= DPOP_MAX_AGE_S && future <= DPOP_MAX_FUTURE_S,
        _ => false,
    }
}

/// Structural claim shape (mirror of the TS malformed checks that do
/// not need the request): jti length, non-empty htm/htu.
pub fn claims_well_formed(claims: &DpopClaims) -> bool {
    (16..=128).contains(&claims.jti.len()) && !claims.htm.is_empty() && !claims.htu.is_empty()
}

impl DpopProof<Unverified> {
    /// Wrap decoded claims + the proof key thumbprint (`jkt`).
    /// Grants nothing until [`DpopProof::verify_signature`].
    pub fn new(claims: DpopClaims, jkt: String) -> Result<Self, DpopError> {
        if !claims_well_formed(&claims) || jkt.is_empty() {
            return Err(DpopError::Malformed);
        }
        Ok(Self {
            claims,
            jkt,
            state: PhantomData,
        })
    }

    /// The only transition out of `Unverified`.
    pub fn verify_signature(
        self,
        verifier: &dyn SignatureVerifier,
        key_id: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<DpopProof<SignatureVerified>, DpopError> {
        if !verifier.verify(key_id, signing_input, signature) {
            return Err(DpopError::SignatureInvalid);
        }
        Ok(DpopProof {
            claims: self.claims,
            jkt: self.jkt,
            state: PhantomData,
        })
    }
}

/// What the request expects the proof to bind to.
pub struct DpopExpect<'a> {
    /// Request method (compared uppercase, as in TS).
    pub method: &'a str,
    /// Accepted normalized `htu` values (proxied + public origin).
    pub accepted_htu: &'a [&'a str],
    /// Current time, seconds since epoch.
    pub now_seconds: i64,
    /// Expected `ath` (base64url SHA-256 of access token), if bound.
    pub expected_ath: Option<&'a str>,
}

impl DpopProof<SignatureVerified> {
    /// Key thumbprint of the verified proof.
    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    /// Bind to the request and consume the jti in one move: method,
    /// URL, freshness and `ath` (constant-time) are checked first, and
    /// only then is the jti burned — a mismatched proof does not
    /// consume the legitimate client's single use. On success the
    /// proof is gone (`Consumed` carries only the jkt for binding).
    pub fn consume(
        self,
        expect: &DpopExpect<'_>,
        replay: &mut dyn ReplayCache,
    ) -> Result<DpopProof<Consumed>, DpopError> {
        if self.claims.htm != expect.method.to_ascii_uppercase() {
            return Err(DpopError::MethodMismatch);
        }
        if !expect.accepted_htu.contains(&self.claims.htu.as_str()) {
            return Err(DpopError::UrlMismatch);
        }
        if !iat_fresh(self.claims.iat, expect.now_seconds) {
            return Err(DpopError::Stale);
        }
        if let Some(expected) = expect.expected_ath {
            let presented = self.claims.ath.as_deref().unwrap_or("");
            if !crate::ct_eq(presented.as_bytes(), expected.as_bytes()) {
                return Err(DpopError::AthMismatch);
            }
        }
        if !replay.insert_if_absent(&self.jkt, &self.claims.jti, self.claims.iat) {
            return Err(DpopError::Replay);
        }
        Ok(DpopProof {
            claims: self.claims,
            jkt: self.jkt,
            state: PhantomData,
        })
    }
}

impl DpopProof<Consumed> {
    /// Thumbprint the token must be bound to (`cnf.jkt`). The proof
    /// itself can never be presented again — no method allows it.
    pub fn bound_jkt(&self) -> &str {
        &self.jkt
    }

    /// Consumed `jti` (for the caller's replay record / audit log).
    pub fn jti(&self) -> &str {
        &self.claims.jti
    }

    /// Proof `iat` (seconds since epoch).
    pub fn iat(&self) -> i64 {
        self.claims.iat
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;
    use alloc::vec::Vec;

    struct Yes;
    impl SignatureVerifier for Yes {
        fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct Cache(BTreeSet<(String, String)>);
    impl ReplayCache for Cache {
        fn insert_if_absent(&mut self, jkt: &str, jti: &str, _iat: i64) -> bool {
            self.0.insert((jkt.to_string(), jti.to_string()))
        }
    }

    fn proof(jti: &str) -> DpopProof<SignatureVerified> {
        let claims = DpopClaims {
            jti: jti.to_string(),
            htm: "POST".to_string(),
            htu: "https://rout.be/oauth/token".to_string(),
            iat: 1_000,
            ath: Some("ath-hash".to_string()),
        };
        DpopProof::new(claims, "thumbprint".to_string())
            .unwrap()
            .verify_signature(&Yes, b"k", b"in", b"sig")
            .unwrap()
    }

    fn expect() -> DpopExpect<'static> {
        DpopExpect {
            method: "post",
            accepted_htu: &["https://rout.be/oauth/token"],
            now_seconds: 1_030,
            expected_ath: Some("ath-hash"),
        }
    }

    #[test]
    fn consume_once_then_replay_refused() {
        let mut cache = Cache::default();
        let consumed = proof("0123456789abcdef")
            .consume(&expect(), &mut cache)
            .unwrap();
        assert_eq!(consumed.bound_jkt(), "thumbprint");
        // A second presentation of the same jti (fresh proof object,
        // same claims) hits the replay cache and is refused.
        assert_eq!(
            proof("0123456789abcdef")
                .consume(&expect(), &mut cache)
                .unwrap_err(),
            DpopError::Replay
        );
    }

    #[test]
    fn mismatch_does_not_burn_jti() {
        let mut cache = Cache::default();
        let mut bad = expect();
        bad.method = "GET";
        assert_eq!(
            proof("0123456789abcdef")
                .consume(&bad, &mut cache)
                .unwrap_err(),
            DpopError::MethodMismatch
        );
        assert!(proof("0123456789abcdef")
            .consume(&expect(), &mut cache)
            .is_ok());
    }

    #[test]
    fn freshness_window_mirrors_ts() {
        assert!(iat_fresh(1_000, 1_060));
        assert!(!iat_fresh(1_000, 1_061));
        assert!(iat_fresh(1_005, 1_000));
        assert!(!iat_fresh(1_006, 1_000));
        assert!(!iat_fresh(i64::MIN, i64::MAX));
        let _ = Vec::<u8>::new();
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn freshness_window_is_exact() {
        let iat: i64 = kani::any();
        let now: i64 = kani::any();
        kani::assume(iat > -1_000_000 && iat < 1_000_000);
        kani::assume(now > -1_000_000 && now < 1_000_000);
        let expected = now - iat <= DPOP_MAX_AGE_S && iat - now <= DPOP_MAX_FUTURE_S;
        assert_eq!(iat_fresh(iat, now), expected);
    }

    #[kani::proof]
    fn extreme_iat_never_fresh() {
        let now: i64 = kani::any();
        kani::assume(now > -1_000_000_000 && now < 1_000_000_000);
        assert!(!iat_fresh(i64::MIN, now));
        assert!(!iat_fresh(i64::MAX, now));
    }
}
