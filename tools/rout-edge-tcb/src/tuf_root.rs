//! TUF root gate (Taak 2, 2026-12-30). Draft-only, gen59 frozen.
//!
//! The missing client-side half of the 2-of-3 hybrid root: canonical
//! deterministic Root serialization, `key_id` binding, and the TUF
//! root chain walk (v1 -> v2 -> v3) with threshold signatures from
//! BOTH the old and the new root set at every rotation.
//!
//! Rules, all fail-closed, present-but-invalid refuses everything:
//! - exactly 3 root keys, threshold exactly 2, hybrid Ed25519 AND
//!   ML-DSA-65 per signer (breaking one algorithm forges nobody);
//! - `key_id = SHA-256(domain || ed25519_pk || ml_dsa_65_pk)`, so a
//!   signature is bound to the exact hybrid key pair, never to a
//!   label or to one algorithm half alone;
//! - a duplicate signature for the same `key_id` is a hard FAIL,
//!   never silently deduplicated into a threshold count;
//! - versions advance by exactly +1: replay of an old root and
//!   version skipping both refuse;
//! - revocations are monotone and carried forward; a revoked key
//!   can never sign again or re-enter a later root set;
//! - the tag `nitrokey-2` is never a root key (that token is not a
//!   custodian in this ceremony), whatever signatures accompany it;
//! - `rout-activate` signer pinning: activation requires the final
//!   root `key_id` set to equal the pinned set exactly.
//!
//! Sans-IO: caller supplies parsed metadata, signatures and `now`.
//! No fetching, no storage, no clock, no real key material here.
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;
use ed25519_dalek::{Signature as EdSig, VerifyingKey as EdKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use sha2::{Digest, Sha256};

pub const DOMAIN: &[u8] = b"ROUT-TUF-ROOT-V1";
pub const MLDSA_CTX: &[u8] = b"ROUT-ROOT-V1";
pub const MLDSA_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1952
pub const MLDSA_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309
pub const ROOT_THRESHOLD: usize = 2;
pub const ROOT_KEYS: usize = 3;
pub const ROOT_MAX_VALIDITY_SECS: i64 = 366 * 24 * 3600;
/// Never a root custodian, by ceremony decision.
pub const FORBIDDEN_TAG: &[u8] = b"nitrokey-2";

pub type KeyId = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootKey {
    /// Custodian tag, e.g. b"nitrokey-1", b"steel-a", b"tkey".
    /// A label only; authority comes from `key_id` + signatures.
    pub tag: Vec<u8>,
    pub ed25519_pk: [u8; 32],
    pub mldsa_pk: Vec<u8>, // MLDSA_PK_LEN bytes
}

impl RootKey {
    /// Binding of the hybrid pair: neither half alone is the key.
    pub fn key_id(&self) -> KeyId {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update(b"/key-id\0");
        h.update(self.ed25519_pk);
        h.update(&(self.mldsa_pk.len() as u32).to_be_bytes());
        h.update(&self.mldsa_pk);
        h.finalize().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub version: u64,
    pub not_before: i64,
    pub expires: i64,
    pub threshold: usize,
    pub keys: Vec<RootKey>,
    /// Key ids revoked up to and including this version (monotone).
    pub revoked: Vec<KeyId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSignature {
    pub key_id: KeyId,
    pub ed25519_sig: [u8; 64],
    pub mldsa_sig: Vec<u8>, // MLDSA_SIG_LEN bytes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRoot {
    pub root: Root,
    pub signatures: Vec<RootSignature>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TufError {
    BadShape,
    BadWindow,
    Expired,
    NotYetValid,
    DuplicateKey,
    DuplicateSignature,
    UnknownSigner,
    RevokedSigner,
    RevokedKeyPresent,
    RevocationDropped,
    ForbiddenCustodian,
    BadSignature,
    InsufficientOldSignatures,
    InsufficientNewSignatures,
    VersionSkip,
    VersionReplay,
    PinMismatch,
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl Root {
    /// Canonical deterministic bytes: fixed field order, keys sorted
    /// by `key_id`, revocations sorted, every variable field
    /// length-prefixed. Input order never changes the encoding, and
    /// no two distinct roots share one. Duplicate key ids refuse.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TufError> {
        let mut keyed: Vec<(KeyId, &RootKey)> = self.keys.iter().map(|k| (k.key_id(), k)).collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        for w in keyed.windows(2) {
            if w[0].0 == w[1].0 {
                return Err(TufError::DuplicateKey);
            }
        }
        let mut revoked = self.revoked.clone();
        revoked.sort();
        for w in revoked.windows(2) {
            if w[0] == w[1] {
                return Err(TufError::BadShape);
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&(self.threshold as u64).to_be_bytes());
        out.extend_from_slice(&(keyed.len() as u32).to_be_bytes());
        for (id, k) in &keyed {
            out.extend_from_slice(id);
            push_lp(&mut out, &k.tag);
            out.extend_from_slice(&k.ed25519_pk);
            push_lp(&mut out, &k.mldsa_pk);
        }
        out.extend_from_slice(&(revoked.len() as u32).to_be_bytes());
        for id in &revoked {
            out.extend_from_slice(id);
        }
        Ok(out)
    }

    pub fn digest(&self) -> Result<KeyId, TufError> {
        let mut h = Sha256::new();
        h.update(self.canonical_bytes()?);
        Ok(h.finalize().into())
    }

    pub fn key_ids(&self) -> Vec<KeyId> {
        let mut ids: Vec<KeyId> = self.keys.iter().map(|k| k.key_id()).collect();
        ids.sort();
        ids
    }
}

/// Shape + window of one root version on its own.
pub fn validate_root(root: &Root, now: i64) -> Result<(), TufError> {
    if root.version == 0
        || root.threshold != ROOT_THRESHOLD
        || root.keys.len() != ROOT_KEYS
        || root.expires <= root.not_before
        || root.expires - root.not_before > ROOT_MAX_VALIDITY_SECS
    {
        return Err(TufError::BadShape);
    }
    if now < root.not_before {
        return Err(TufError::NotYetValid);
    }
    if now >= root.expires {
        return Err(TufError::Expired);
    }
    let ids = root.key_ids();
    for w in ids.windows(2) {
        if w[0] == w[1] {
            return Err(TufError::DuplicateKey);
        }
    }
    for k in &root.keys {
        if k.tag.is_empty() || k.tag.len() > 32 || k.mldsa_pk.len() != MLDSA_PK_LEN {
            return Err(TufError::BadShape);
        }
        if k.tag == FORBIDDEN_TAG {
            return Err(TufError::ForbiddenCustodian);
        }
        if root.revoked.contains(&k.key_id()) {
            return Err(TufError::RevokedKeyPresent);
        }
    }
    // Tags distinct: two custodians never share one label.
    for i in 0..root.keys.len() {
        for j in i + 1..root.keys.len() {
            if root.keys[i].tag == root.keys[j].tag {
                return Err(TufError::BadShape);
            }
        }
    }
    root.canonical_bytes()?;
    Ok(())
}

fn verify_one(key: &RootKey, msg: &[u8], sig: &RootSignature) -> Result<(), TufError> {
    let ed = EdKey::from_bytes(&key.ed25519_pk).map_err(|_| TufError::BadSignature)?;
    ed.verify_strict(msg, &EdSig::from_bytes(&sig.ed25519_sig))
        .map_err(|_| TufError::BadSignature)?;
    if sig.mldsa_sig.len() != MLDSA_SIG_LEN {
        return Err(TufError::BadSignature);
    }
    let mut pk = [0u8; MLDSA_PK_LEN];
    pk.copy_from_slice(&key.mldsa_pk);
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk).map_err(|_| TufError::BadSignature)?;
    let mut sg = [0u8; MLDSA_SIG_LEN];
    sg.copy_from_slice(&sig.mldsa_sig);
    if pk.verify(msg, &sg, MLDSA_CTX) {
        Ok(())
    } else {
        Err(TufError::BadSignature)
    }
}

/// Count distinct valid signers of `signed` from `allowed` keys.
/// Hard FAIL on: duplicate `key_id` signature, signer outside
/// `allowed`, revoked signer, or any present-but-invalid signature.
/// A signer present in both old and new sets legitimately counts
/// toward both thresholds (TUF rotation), but one physical
/// signature entry is never counted twice within one set.
pub fn count_signers(
    signed: &SignedRoot,
    allowed: &[RootKey],
    revoked: &[KeyId],
) -> Result<usize, TufError> {
    let digest = signed.root.digest()?;
    let mut msg = Vec::with_capacity(DOMAIN.len() + 32);
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(&digest);
    let mut seen: Vec<KeyId> = Vec::new();
    let mut count = 0usize;
    for sig in &signed.signatures {
        if seen.contains(&sig.key_id) {
            return Err(TufError::DuplicateSignature);
        }
        seen.push(sig.key_id);
        if revoked.contains(&sig.key_id) {
            return Err(TufError::RevokedSigner);
        }
        let key = allowed
            .iter()
            .find(|k| k.key_id() == sig.key_id)
            .ok_or(TufError::UnknownSigner)?;
        verify_one(key, &msg, sig)?;
        count += 1;
    }
    Ok(count)
}

/// Pure rotation decision, exact characterisation for Kani: the
/// step is accepted iff version advances by exactly one, both
/// thresholds are met by distinct signers, no duplicate signature
/// was presented, and no revocation was dropped or resurrected.
pub fn chain_step_ok(
    prev_version: u64,
    next_version: u64,
    old_signers: usize,
    new_signers: usize,
    duplicate_signature: bool,
    revocation_dropped: bool,
) -> bool {
    prev_version.checked_add(1) == Some(next_version)
        && old_signers >= ROOT_THRESHOLD
        && old_signers <= ROOT_KEYS
        && new_signers >= ROOT_THRESHOLD
        && new_signers <= ROOT_KEYS
        && !duplicate_signature
        && !revocation_dropped
}

/// One rotation step `prev -> next`: threshold of BOTH sets over
/// the canonical bytes of `next`, version exactly +1, revocations
/// monotone. `next` signatures are the single presented list; a
/// custodian in both sets signs once and counts for both.
pub fn validate_rotation(prev: &Root, next: &SignedRoot, now: i64) -> Result<(), TufError> {
    if next.root.version <= prev.version {
        return Err(TufError::VersionReplay);
    }
    if next.root.version != prev.version + 1 {
        return Err(TufError::VersionSkip);
    }
    validate_root(&next.root, now)?;
    for id in &prev.revoked {
        if !next.root.revoked.contains(id) {
            return Err(TufError::RevocationDropped);
        }
    }
    // Old-set count: signers who are in the old set. Signatures
    // from new-only custodians are not "unknown" here; they are
    // judged by the new-set count below. Duplicate key_id across
    // the whole list is still a hard FAIL in both passes, and a
    // signature from a key in neither set fails the new pass.
    let old_count = count_subset(next, &prev.keys, &prev.revoked, true)?;
    if old_count < ROOT_THRESHOLD {
        return Err(TufError::InsufficientOldSignatures);
    }
    let new_count = count_signers(next, &union_keys(prev, &next.root), &prev.revoked)
        .map(|_| count_subset(next, &next.root.keys, &next.root.revoked, false))
        .and_then(|r| r)?;
    if new_count < ROOT_THRESHOLD {
        return Err(TufError::InsufficientNewSignatures);
    }
    if !chain_step_ok(
        prev.version,
        next.root.version,
        old_count,
        new_count,
        false,
        false,
    ) {
        return Err(TufError::BadShape);
    }
    Ok(())
}

fn union_keys(a: &Root, b: &Root) -> Vec<RootKey> {
    let mut out = a.keys.clone();
    for k in &b.keys {
        if !out.iter().any(|x| x.key_id() == k.key_id()) {
            out.push(k.clone());
        }
    }
    out
}

/// Like `count_signers`, but signatures from keys outside
/// `allowed` are skipped for this subset count instead of
/// refusing; duplicates and revoked signers still hard-FAIL, and
/// every signature that does count must fully verify (AND).
fn count_subset(
    signed: &SignedRoot,
    allowed: &[RootKey],
    revoked: &[KeyId],
    strict_revoked: bool,
) -> Result<usize, TufError> {
    let digest = signed.root.digest()?;
    let mut msg = Vec::with_capacity(DOMAIN.len() + 32);
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(&digest);
    let mut seen: Vec<KeyId> = Vec::new();
    let mut count = 0usize;
    for sig in &signed.signatures {
        if seen.contains(&sig.key_id) {
            return Err(TufError::DuplicateSignature);
        }
        seen.push(sig.key_id);
        let found = allowed.iter().find(|k| k.key_id() == sig.key_id);
        // Old-side pass is strict: a key revoked in `prev` signing
        // again is replay. New-side pass is not: a custodian
        // revoked by this very rotation may still co-sign its own
        // removal on the old side; it simply does not count new.
        if revoked.contains(&sig.key_id) && (strict_revoked || found.is_some()) {
            return Err(TufError::RevokedSigner);
        }
        if let Some(key) = found {
            verify_one(key, &msg, sig)?;
            count += 1;
        }
    }
    Ok(count)
}

/// TUF client chain walk: `trusted` is the pinned genesis root
/// (must itself carry a threshold of its own keys), then each
/// update in order. Returns the final accepted root. Any failure
/// anywhere refuses the whole chain; there is no partial trust.
pub fn walk_chain(
    trusted: &SignedRoot,
    updates: &[SignedRoot],
    now: i64,
) -> Result<Root, TufError> {
    validate_root(&trusted.root, now)?;
    if count_signers(trusted, &trusted.root.keys, &trusted.root.revoked)? < ROOT_THRESHOLD {
        return Err(TufError::InsufficientNewSignatures);
    }
    let mut current = trusted.root.clone();
    for next in updates {
        validate_rotation(&current, next, now)?;
        current = next.root.clone();
    }
    Ok(current)
}

/// rout-activate signer pinning: walk the chain, then require the
/// final root key set to equal the pinned `key_id` set exactly
/// (order-free). A valid-but-unpinned rotation never activates.
pub fn activate_gate(
    trusted: &SignedRoot,
    updates: &[SignedRoot],
    pinned_key_ids: &[KeyId],
    now: i64,
) -> Result<Root, TufError> {
    let final_root = walk_chain(trusted, updates, now)?;
    let mut pinned = pinned_key_ids.to_vec();
    pinned.sort();
    if pinned.len() != ROOT_KEYS || final_root.key_ids() != pinned {
        return Err(TufError::PinMismatch);
    }
    Ok(final_root)
}
