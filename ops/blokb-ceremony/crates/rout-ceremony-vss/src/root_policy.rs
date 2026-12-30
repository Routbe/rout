//! TUF-style root policy validation for the 2-of-3 hybrid root.
//!
//! Model (TUF roles, ROUT parameters):
//! - **root**: 2-of-3 custodians, each hybrid Ed25519+ML-DSA-65 AND.
//!   Offline. Signs only root rotations and role delegations.
//! - **targets / daily release key**: one online key, validity
//!   90..=180 days, delegated by root, revocable by root rotation.
//! - **timestamp**: one online key, validity <= 30 days, signs only
//!   freshness. Compromise is a freeze/rollback nuisance, never a
//!   release forgery, because snapshot/targets stay root-delegated.
//! - **snapshot**: delegated with targets in this profile.
//!
//! This module validates metadata shape and rotation rules. It does
//! not fetch, store, or trust anything: callers supply parsed
//! metadata and signature counts from `transcript::count_valid_signers`
//! (or the equivalent root-metadata signature check) and get an exact
//! accept/reject with a named reason. Times are Unix seconds supplied
//! by the caller (Sans-IO); no clock is read here.

extern crate alloc;
use alloc::vec::Vec;

pub const ROOT_THRESHOLD: usize = 2;
pub const ROOT_CUSTODIANS: usize = 3;
pub const DAILY_MIN_VALIDITY_SECS: i64 = 90 * 24 * 3600;
pub const DAILY_MAX_VALIDITY_SECS: i64 = 180 * 24 * 3600;
pub const TIMESTAMP_MAX_VALIDITY_SECS: i64 = 30 * 24 * 3600;
pub const ROOT_MAX_VALIDITY_SECS: i64 = 366 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Root,
    Targets,
    Snapshot,
    Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDelegation {
    pub role: Role,
    /// Key ids (hashes of hybrid public keys), hex or raw: opaque,
    /// compared for equality/uniqueness only.
    pub key_ids: Vec<Vec<u8>>,
    pub threshold: usize,
    pub not_before: i64,
    pub expires: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootMetadata {
    pub version: u64,
    pub not_before: i64,
    pub expires: i64,
    pub delegations: Vec<RoleDelegation>,
    /// Key ids revoked by this root version. A revoked id must not
    /// appear in any delegation of this or later versions.
    pub revoked_key_ids: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    Expired,
    NotYetValid,
    ValidityTooLong,
    ValidityTooShort,
    BadRootShape,
    BadDailyShape,
    BadTimestampShape,
    MissingRole,
    DuplicateKey,
    RevokedKeyPresent,
    VersionNotMonotonic,
    InsufficientOldSignatures,
    InsufficientNewSignatures,
    RevocationNotCarriedForward,
}

fn delegation(meta: &RootMetadata, role: Role) -> Result<&RoleDelegation, PolicyError> {
    meta.delegations
        .iter()
        .find(|d| d.role == role)
        .ok_or(PolicyError::MissingRole)
}

/// Validate one root metadata version on its own (shape + windows).
pub fn validate_root(meta: &RootMetadata, now: i64) -> Result<(), PolicyError> {
    if now < meta.not_before {
        return Err(PolicyError::NotYetValid);
    }
    if now >= meta.expires {
        return Err(PolicyError::Expired);
    }
    if meta.expires - meta.not_before > ROOT_MAX_VALIDITY_SECS {
        return Err(PolicyError::ValidityTooLong);
    }
    for role in [Role::Root, Role::Targets, Role::Snapshot, Role::Timestamp] {
        delegation(meta, role)?;
    }
    let root = delegation(meta, Role::Root)?;
    if root.threshold != ROOT_THRESHOLD || root.key_ids.len() != ROOT_CUSTODIANS {
        return Err(PolicyError::BadRootShape);
    }
    // Daily release key: exactly one key, threshold 1, 90..=180 days.
    let targets = delegation(meta, Role::Targets)?;
    if targets.threshold != 1 || targets.key_ids.len() != 1 {
        return Err(PolicyError::BadDailyShape);
    }
    let daily_validity = targets.expires - targets.not_before;
    if daily_validity < DAILY_MIN_VALIDITY_SECS {
        return Err(PolicyError::ValidityTooShort);
    }
    if daily_validity > DAILY_MAX_VALIDITY_SECS {
        return Err(PolicyError::ValidityTooLong);
    }
    // Timestamp key: exactly one, threshold 1, <= 30 days.
    let ts = delegation(meta, Role::Timestamp)?;
    if ts.threshold != 1 || ts.key_ids.len() != 1 {
        return Err(PolicyError::BadTimestampShape);
    }
    if ts.expires - ts.not_before > TIMESTAMP_MAX_VALIDITY_SECS {
        return Err(PolicyError::ValidityTooLong);
    }
    // No key id reused across roles, none revoked-but-present.
    let mut all: Vec<&Vec<u8>> = Vec::new();
    for d in &meta.delegations {
        for id in &d.key_ids {
            if all.contains(&id) {
                return Err(PolicyError::DuplicateKey);
            }
            if meta.revoked_key_ids.contains(id) {
                return Err(PolicyError::RevokedKeyPresent);
            }
            all.push(id);
        }
    }
    Ok(())
}

/// Validate a root rotation `old -> new` (TUF rule: signed by a
/// threshold of BOTH the old and the new root). Signature counts are
/// distinct custodians with valid hybrid AND signatures, counted by
/// the caller over the canonical new-root bytes. Revocations are
/// monotone: a key revoked in `old` stays revoked in `new`, so a
/// rotation can never resurrect a compromised key.
pub fn validate_rotation(
    old: &RootMetadata,
    new: &RootMetadata,
    old_signers: usize,
    new_signers: usize,
    now: i64,
) -> Result<(), PolicyError> {
    if new.version != old.version + 1 {
        return Err(PolicyError::VersionNotMonotonic);
    }
    if old_signers < ROOT_THRESHOLD {
        return Err(PolicyError::InsufficientOldSignatures);
    }
    if new_signers < ROOT_THRESHOLD {
        return Err(PolicyError::InsufficientNewSignatures);
    }
    for id in &old.revoked_key_ids {
        if !new.revoked_key_ids.contains(id) {
            return Err(PolicyError::RevocationNotCarriedForward);
        }
    }
    validate_root(new, now)
}
