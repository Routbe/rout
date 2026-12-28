//! RFC 6962 Merkle inclusion-proof verification — the proof shape
//! C2SP tlog / Sigsum checkpoints commit to — plus a strict parser
//! for the C2SP signed-checkpoint text format.
//!
//! REAL: leaf/node hashing, inclusion verification with exact
//! proof-length and index bounds, checkpoint parsing.
//! STUB (labelled, fail-closed): checkpoint signature verification
//! and consistency proofs return
//! [`Error::SignatureVerificationNotImplemented`] /
//! [`Error::ConsistencyNotImplemented`]. A parsed checkpoint is
//! never trusted until signature verification lands with the
//! witness/key policy.

use alloc::{string::String, vec::Vec};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::encoding::base64_decode_canonical;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    MalformedCheckpoint,
    ProofMismatch,
    SignatureVerificationNotImplemented,
    ConsistencyNotImplemented,
}

pub fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf);
    h.finalize().into()
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Exact RFC 6962 audit-path length for `index` in a tree of
/// `tree_size` leaves. `None` for an out-of-range index/empty tree.
pub fn expected_proof_len(index: u64, tree_size: u64) -> Option<usize> {
    if tree_size == 0 || index >= tree_size {
        return None;
    }
    // RFC 6962 §2.1.1 iterative algorithm, counting steps.
    let (mut idx, mut last) = (index, tree_size - 1);
    let mut len = 0usize;
    while last > 0 {
        if idx % 2 == 1 || idx < last {
            len += 1;
        }
        idx /= 2;
        last /= 2;
    }
    Some(len)
}

/// Verify that `leaf` sits at `index` in the tree of `tree_size`
/// leaves whose root is `root`, given the audit `path`
/// (leaf-to-root order). Strict: wrong path length, out-of-range
/// index and empty tree all fail before hashing.
pub fn verify_inclusion(
    leaf: &[u8],
    index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    root: &[u8; 32],
) -> Result<(), Error> {
    if expected_proof_len(index, tree_size) != Some(path.len()) {
        return Err(Error::InvalidInput);
    }
    let (mut idx, mut last) = (index, tree_size - 1);
    let mut hash = leaf_hash(leaf);
    let mut step = 0usize;
    while last > 0 {
        if idx % 2 == 1 {
            hash = node_hash(&path[step], &hash);
            step += 1;
        } else if idx < last {
            hash = node_hash(&hash, &path[step]);
            step += 1;
        }
        idx /= 2;
        last /= 2;
    }
    if hash.ct_eq(root).unwrap_u8() == 1 {
        Ok(())
    } else {
        Err(Error::ProofMismatch)
    }
}

/// Parsed C2SP checkpoint body (origin / tree size / root hash).
/// Parsing only — see module docs for the signature stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    /// Raw signature lines after the blank-line separator, kept
    /// opaque until signature verification is implemented.
    pub signature_lines: Vec<String>,
}

pub fn parse_checkpoint(text: &str) -> Result<Checkpoint, Error> {
    let (body, sigs) = text.split_once("\n\n").ok_or(Error::MalformedCheckpoint)?;
    let mut lines = body.lines();
    let origin = lines.next().ok_or(Error::MalformedCheckpoint)?;
    if origin.is_empty() || origin.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::MalformedCheckpoint);
    }
    let size_line = lines.next().ok_or(Error::MalformedCheckpoint)?;
    // Decimal, no sign, no leading zeros (except "0" itself, which
    // then fails the non-empty-tree rule below).
    if size_line.is_empty()
        || !size_line.bytes().all(|b| b.is_ascii_digit())
        || (size_line.len() > 1 && size_line.starts_with('0'))
    {
        return Err(Error::MalformedCheckpoint);
    }
    let tree_size: u64 = size_line.parse().map_err(|_| Error::MalformedCheckpoint)?;
    if tree_size == 0 {
        return Err(Error::MalformedCheckpoint);
    }
    let root_b64 = lines.next().ok_or(Error::MalformedCheckpoint)?;
    let root_bytes = base64_decode_canonical(root_b64).ok_or(Error::MalformedCheckpoint)?;
    let root_hash: [u8; 32] = root_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::MalformedCheckpoint)?;
    if lines.next().is_some() {
        // Extension lines are not part of this skeleton's accepted
        // shape; refuse rather than silently ignore.
        return Err(Error::MalformedCheckpoint);
    }
    let signature_lines: Vec<String> = sigs
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    if signature_lines.is_empty()
        || signature_lines
            .iter()
            .any(|l| !l.starts_with("— ") && !l.starts_with("- "))
    {
        return Err(Error::MalformedCheckpoint);
    }
    Ok(Checkpoint {
        origin: String::from(origin),
        tree_size,
        root_hash,
        signature_lines,
    })
}

/// STUB: checkpoint signature verification is not implemented in
/// this skeleton. Always fails closed.
pub fn verify_checkpoint_signature(_checkpoint: &Checkpoint) -> Result<(), Error> {
    Err(Error::SignatureVerificationNotImplemented)
}

/// STUB: consistency proofs are not implemented in this skeleton.
pub fn verify_consistency() -> Result<(), Error> {
    Err(Error::ConsistencyNotImplemented)
}
