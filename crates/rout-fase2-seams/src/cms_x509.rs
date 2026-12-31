//! #368 caller seam: X.509 path validation policy, CMS signature dispatch,
//! VOPRF endpoint rate-limiting + nullifier replay cache.
//! Signature cryptography itself is caller-provided via `SigVerifier`
//! (OpenSSL/ring in production); every policy decision lives here.
use crate::hash::{ct_eq, sha256};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    pub subject: String,
    pub issuer: String,
    pub not_before: u64,
    pub not_after: u64,
    pub is_ca: bool,
    pub path_len: Option<u32>,
    pub key_usage_cert_sign: bool,
    pub eku_code_signing: bool,
    pub spki_sha256: [u8; 32],
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Expired,
    NotYetValid,
    NotCa,
    PathLenExceeded,
    BadKeyUsage,
    BadEku,
    ChainBreak,
    UntrustedRoot,
    PinMismatch,
    ClockSkew,
    Empty,
}
pub const MAX_CLOCK_SKEW: u64 = 300; // seconds, both directions

/// Leaf-first chain, last element must be the pinned trust anchor.
/// `now`/`peer_now` disagreement beyond MAX_CLOCK_SKEW fails closed (chaos clock gate).
pub fn validate_path(
    chain: &[CertFacts],
    pinned_root_spki: &[u8; 32],
    now: u64,
    peer_now: u64,
) -> Result<(), PathError> {
    if chain.is_empty() {
        return Err(PathError::Empty);
    }
    if now.abs_diff(peer_now) > MAX_CLOCK_SKEW {
        return Err(PathError::ClockSkew);
    }
    for c in chain {
        if now < c.not_before {
            return Err(PathError::NotYetValid);
        }
        if now > c.not_after {
            return Err(PathError::Expired);
        }
    }
    let root = chain.last().unwrap();
    if !ct_eq(&root.spki_sha256, pinned_root_spki) {
        return Err(PathError::PinMismatch);
    }
    if root.subject != root.issuer {
        return Err(PathError::UntrustedRoot);
    }
    for i in 0..chain.len() - 1 {
        if chain[i].issuer != chain[i + 1].subject {
            return Err(PathError::ChainBreak);
        }
    }
    // CA checks for every issuer above the leaf
    // ca_below = CA certs strictly below the issuer being checked
    for (ca_below, c) in chain[1..].iter().enumerate() {
        let ca_below = ca_below as u32;
        if !c.is_ca {
            return Err(PathError::NotCa);
        }
        if !c.key_usage_cert_sign {
            return Err(PathError::BadKeyUsage);
        }
        if let Some(pl) = c.path_len {
            if ca_below > pl {
                return Err(PathError::PathLenExceeded);
            }
        }
    }
    if !chain[0].eku_code_signing {
        return Err(PathError::BadEku);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    RsaPssSha256,
    EcdsaP256Sha256,
    Ed25519,
    Ed448,
}
pub trait SigVerifier {
    fn verify(&self, alg: SigAlg, spki: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}
#[derive(Debug, PartialEq, Eq)]
pub enum CmsError {
    BadSignature,
    DigestMismatch,
    RateLimited,
    Replay,
}
pub fn cms_verify<V: SigVerifier>(
    v: &V,
    alg: SigAlg,
    spki: &[u8],
    signed_attrs_der: &[u8],
    content: &[u8],
    expected_digest: &[u8; 32],
    sig: &[u8],
) -> Result<(), CmsError> {
    if !ct_eq(&sha256(content), expected_digest) {
        return Err(CmsError::DigestMismatch);
    }
    if !v.verify(alg, spki, signed_attrs_der, sig) {
        return Err(CmsError::BadSignature);
    }
    Ok(())
}

/// VOPRF evaluate/spend endpoint limiter: per-client token bucket + global
/// cap + bounded nullifier replay cache. The spend verifier holds the key
/// (key oracle, #368) so this is a hard gate, not advisory.
pub struct VoprfLimiter {
    per_client: HashMap<String, (f64, u64)>,
    global: (f64, u64),
    pub rate_per_sec: f64,
    pub burst: f64,
    pub global_rate: f64,
    pub global_burst: f64,
    nullifiers: HashSet<[u8; 32]>,
    pub max_nullifiers: usize,
    pub allowed: u64,
    pub denied: u64,
    pub replays: u64,
}
impl VoprfLimiter {
    pub fn new(rate_per_sec: f64, burst: f64, global_rate: f64, global_burst: f64) -> Self {
        Self {
            per_client: HashMap::new(),
            global: (global_burst, 0),
            rate_per_sec,
            burst,
            global_rate,
            global_burst,
            nullifiers: HashSet::new(),
            max_nullifiers: 1_000_000,
            allowed: 0,
            denied: 0,
            replays: 0,
        }
    }
    fn take(bucket: &mut (f64, u64), rate: f64, burst: f64, now: u64) -> bool {
        let elapsed = now.saturating_sub(bucket.1) as f64;
        bucket.0 = (bucket.0 + elapsed * rate).min(burst);
        bucket.1 = now;
        if bucket.0 >= 1.0 {
            bucket.0 -= 1.0;
            true
        } else {
            false
        }
    }
    pub fn allow_evaluate(&mut self, client: &str, now: u64) -> bool {
        // global first: a flood from one client must not starve accounting
        let g = Self::take(&mut self.global, self.global_rate, self.global_burst, now);
        if !g {
            self.denied += 1;
            return false;
        }
        let e = self
            .per_client
            .entry(client.into())
            .or_insert((self.burst, now));
        let ok = Self::take(e, self.rate_per_sec, self.burst, now);
        if ok {
            self.allowed += 1;
        } else {
            self.denied += 1;
        }
        ok
    }
    /// Spend: nullifier recorded exactly once; cache-full fails closed.
    pub fn spend(&mut self, nullifier: [u8; 32]) -> Result<(), CmsError> {
        if self.nullifiers.contains(&nullifier) {
            self.replays += 1;
            return Err(CmsError::Replay);
        }
        if self.nullifiers.len() >= self.max_nullifiers {
            return Err(CmsError::RateLimited);
        }
        self.nullifiers.insert(nullifier);
        Ok(())
    }
    pub fn nullifier_count(&self) -> usize {
        self.nullifiers.len()
    }
}
