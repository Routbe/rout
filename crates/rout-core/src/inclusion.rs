//! RFC 6962 Merkle inclusion + consistency proof verification and
//! C2SP tlog checkpoint verification (signed-note log signature,
//! `cosignature/v1` witness cosignatures, multi-witness quorum,
//! split-view / rollback transition checks).
//!
//! REAL, no stubs: leaf/node hashing, inclusion verification with
//! exact proof-length and index bounds, consistency verification
//! (recursive mirror of RFC 6962 SUBPROOF, exact node consumption),
//! strict checkpoint parsing over the exact signed bytes, Ed25519
//! strict verification of the log signature (type 0x01) and of
//! witness cosignatures (type 0x04, timestamped), quorum counting
//! over distinct configured witnesses, and transition verification
//! against a previously verified checkpoint.
//!
//! Trust inputs are injectable only: this module contains no log
//! or witness key, no origin and no clock. Callers supply
//! [`VerifierKey`] values (hardware witness public keys included)
//! and the current time inside [`QuorumPolicy`]. A parsed
//! checkpoint is never trusted; only [`VerifiedCheckpoint`]
//! returned by [`verify_checkpoint`] / [`verify_transition`] is.

use alloc::{format, string::String, vec::Vec};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::encoding::base64_decode_canonical;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    MalformedCheckpoint,
    ProofMismatch,
    /// Tree size went backwards against a verified checkpoint.
    Rollback,
    /// Same origin and size as a verified checkpoint, other root,
    /// or a consistency proof that does not connect the roots:
    /// the log presented two histories.
    SplitView,
    /// Origin differs from the verified checkpoint / log key name.
    OriginMismatch,
    /// No valid log signature (type 0x01) from the configured key.
    LogSignatureInvalid,
    /// A signature line naming a configured witness failed
    /// verification, or its timestamp is outside policy. Known
    /// names failing is a hard error, never silently ignored.
    WitnessSignatureInvalid,
    /// Fewer distinct valid witnesses than the quorum requires.
    QuorumNotMet {
        have: usize,
        need: usize,
    },
    /// Policy itself is unusable (quorum 0, quorum above the
    /// configured witness count, duplicate witness name/key).
    InvalidPolicy,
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

/// Exact RFC 6962 consistency-proof node count for `old` -> `new`.
/// `None` for an empty old tree or a rollback (`old > new`).
pub fn expected_consistency_len(old_size: u64, new_size: u64) -> Option<usize> {
    if old_size == 0 || old_size > new_size {
        return None;
    }
    fn count(m: u64, n: u64, b: bool) -> usize {
        if m == n {
            return usize::from(!b);
        }
        let k = largest_pow2_below(n);
        if m <= k {
            count(m, k, b) + 1
        } else {
            count(m - k, n - k, false) + 1
        }
    }
    Some(count(old_size, new_size, true))
}

fn largest_pow2_below(n: u64) -> u64 {
    // n >= 2 at every call site (m < n and m >= 1).
    1u64 << (63 - (n - 1).leading_zeros())
}

/// Verify an RFC 6962 consistency proof: the tree of `new_size`
/// leaves with root `new_root` is an append-only extension of the
/// tree of `old_size` leaves with root `old_root`.
///
/// The recursion mirrors SUBPROOF(m, D[n], b) exactly and consumes
/// proof nodes in proof order; the node count must match
/// [`expected_consistency_len`] before any hashing, so truncated
/// and extended proofs fail as `InvalidInput`. `old_size ==
/// new_size` requires an empty proof and equal roots (a different
/// root at the same size is [`Error::SplitView`]); `old_size >
/// new_size` is [`Error::Rollback`].
pub fn verify_consistency(
    old_size: u64,
    old_root: &[u8; 32],
    new_size: u64,
    new_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), Error> {
    if old_size == 0 {
        return Err(Error::InvalidInput);
    }
    if old_size > new_size {
        return Err(Error::Rollback);
    }
    if expected_consistency_len(old_size, new_size) != Some(proof.len()) {
        return Err(Error::InvalidInput);
    }
    if old_size == new_size {
        return if old_root.ct_eq(new_root).unwrap_u8() == 1 {
            Ok(())
        } else {
            Err(Error::SplitView)
        };
    }
    // Returns (root of the first m leaves of this subtree, root of
    // all n leaves). When `b` holds, the m-tree is the previously
    // verified tree, so its root is `old_root` and no proof node
    // is consumed for it (SUBPROOF(m, D[m], true) = {}).
    fn rec(
        m: u64,
        n: u64,
        b: bool,
        old_root: &[u8; 32],
        proof: &[[u8; 32]],
        idx: &mut usize,
    ) -> ([u8; 32], [u8; 32]) {
        if m == n {
            if b {
                return (*old_root, *old_root);
            }
            let node = proof[*idx];
            *idx += 1;
            return (node, node);
        }
        let k = largest_pow2_below(n);
        if m <= k {
            let (prefix, left) = rec(m, k, b, old_root, proof, idx);
            let right = proof[*idx];
            *idx += 1;
            (prefix, node_hash(&left, &right))
        } else {
            let (prefix_right, right) = rec(m - k, n - k, false, old_root, proof, idx);
            let left = proof[*idx];
            *idx += 1;
            (node_hash(&left, &prefix_right), node_hash(&left, &right))
        }
    }
    let mut idx = 0usize;
    let (prefix, full) = rec(old_size, new_size, true, old_root, proof, &mut idx);
    debug_assert_eq!(idx, proof.len());
    if prefix.ct_eq(old_root).unwrap_u8() != 1 {
        return Err(Error::SplitView);
    }
    if full.ct_eq(new_root).unwrap_u8() != 1 {
        return Err(Error::ProofMismatch);
    }
    Ok(())
}

/// One parsed signature line of a signed note: key name, 4-byte
/// key ID and the raw signature payload after the key ID (64 bytes
/// for a log signature, 72 for a witness cosignature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureLine {
    pub name: String,
    pub key_id: [u8; 4],
    pub payload: Vec<u8>,
}

/// Parsed C2SP checkpoint. Parsing only: nothing here is trusted
/// until [`verify_checkpoint`] returns a [`VerifiedCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    /// Extension lines after the root hash, verbatim. They are
    /// part of the signed body and of every cosigned message.
    pub extensions: Vec<String>,
    /// The exact note text the signatures cover, including the
    /// final newline, excluding the blank-line separator and the
    /// signature lines. Never re-serialised from parsed fields.
    pub body: String,
    pub signatures: Vec<SignatureLine>,
}

const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;
const MAX_SIGNATURE_LINES: usize = 64;

fn valid_key_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '+')
}

/// Strict C2SP tlog-checkpoint / signed-note parser. Refuses, among
/// others: oversize notes, CR or other control characters, a
/// missing blank-line separator, non-canonical size or base64,
/// empty extension lines, signature lines that are not exactly
/// `— <name> <canonical-base64>`, duplicate (name, key ID) pairs
/// and more than 64 signature lines.
pub fn parse_checkpoint(text: &str) -> Result<Checkpoint, Error> {
    if text.len() > MAX_CHECKPOINT_BYTES
        || !text.ends_with('\n')
        || text.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(Error::MalformedCheckpoint);
    }
    let (body, sig_block) = text.split_once("\n\n").ok_or(Error::MalformedCheckpoint)?;
    // `body` lost its final newline to the separator split; the
    // signed text is body + "\n". Reconstructing that one byte is
    // exact: split_once consumed precisely "\n\n" after it.
    let mut signed_body = String::from(body);
    signed_body.push('\n');
    let mut lines = body.lines();
    let origin = lines.next().ok_or(Error::MalformedCheckpoint)?;
    if !valid_key_name(origin) {
        return Err(Error::MalformedCheckpoint);
    }
    let size_line = lines.next().ok_or(Error::MalformedCheckpoint)?;
    if size_line.is_empty()
        || !size_line.bytes().all(|b| b.is_ascii_digit())
        || (size_line.len() > 1 && size_line.starts_with('0'))
    {
        return Err(Error::MalformedCheckpoint);
    }
    let tree_size: u64 = size_line.parse().map_err(|_| Error::MalformedCheckpoint)?;
    if tree_size == 0 || tree_size >= (1u64 << 63) {
        return Err(Error::MalformedCheckpoint);
    }
    let root_b64 = lines.next().ok_or(Error::MalformedCheckpoint)?;
    let root_bytes = base64_decode_canonical(root_b64).ok_or(Error::MalformedCheckpoint)?;
    let root_hash: [u8; 32] = root_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::MalformedCheckpoint)?;
    let extensions: Vec<String> = lines.map(String::from).collect();
    if extensions.iter().any(|l| l.is_empty()) {
        return Err(Error::MalformedCheckpoint);
    }
    let mut signatures: Vec<SignatureLine> = Vec::new();
    for line in sig_block.lines() {
        let rest = line
            .strip_prefix("\u{2014} ")
            .ok_or(Error::MalformedCheckpoint)?;
        let (name, b64) = rest.split_once(' ').ok_or(Error::MalformedCheckpoint)?;
        if !valid_key_name(name) || b64.contains(' ') {
            return Err(Error::MalformedCheckpoint);
        }
        let raw = base64_decode_canonical(b64).ok_or(Error::MalformedCheckpoint)?;
        if raw.len() < 4 {
            return Err(Error::MalformedCheckpoint);
        }
        let key_id: [u8; 4] = raw[..4].try_into().unwrap();
        if signatures
            .iter()
            .any(|s: &SignatureLine| s.name == name && s.key_id == key_id)
        {
            return Err(Error::MalformedCheckpoint);
        }
        signatures.push(SignatureLine {
            name: String::from(name),
            key_id,
            payload: raw[4..].to_vec(),
        });
    }
    if signatures.is_empty() || signatures.len() > MAX_SIGNATURE_LINES {
        return Err(Error::MalformedCheckpoint);
    }
    Ok(Checkpoint {
        origin: String::from(origin),
        tree_size,
        root_hash,
        extensions,
        body: signed_body,
        signatures,
    })
}

/// A configured verifier key: log key or witness key. Injectable
/// only — callers load these from their own trust policy (hardware
/// witness public keys included); none is compiled into this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifierKey<'a> {
    pub name: &'a str,
    pub public_key: [u8; 32],
}

/// C2SP key ID: first 4 bytes of
/// SHA-256(name || 0x0A || signature type || public key).
pub fn key_id(name: &str, signature_type: u8, public_key: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0x0A, signature_type]);
    h.update(public_key);
    let digest = h.finalize();
    digest[..4].try_into().unwrap()
}

/// Strict Ed25519 verification (RFC 8032, cofactorless equation,
/// small-order and non-canonical points refused by
/// `verify_strict`). Exposed so callers can check injected
/// hardware witness keys against known vectors before use.
pub fn verify_ed25519_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), Error> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| Error::InvalidInput)?;
    if key.is_weak() {
        return Err(Error::InvalidInput);
    }
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| Error::ProofMismatch)
}

/// Quorum and cosignature-time policy. `now_unix` is injected by
/// the caller (Sans-IO: no clock in this crate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumPolicy {
    /// Distinct valid witnesses required; at least 1.
    pub quorum: usize,
    pub now_unix: u64,
    /// Cosignatures older than this do not count (and a configured
    /// witness presenting only a stale cosignature fails hard).
    /// `None` accepts any past timestamp.
    pub max_cosignature_age_secs: Option<u64>,
    /// How far a cosignature timestamp may lie in the future.
    pub max_future_skew_secs: u64,
}

/// A checkpoint whose log signature verified and whose witness
/// quorum was met. The only checkpoint value callers may trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    /// Distinct witnesses whose cosignature verified, in
    /// configured-witness order.
    pub witnesses: Vec<String>,
    /// Their cosignature timestamps, same order.
    pub cosignature_times: Vec<u64>,
}

fn verify_parsed(
    cp: &Checkpoint,
    log_key: &VerifierKey<'_>,
    witnesses: &[VerifierKey<'_>],
    policy: &QuorumPolicy,
) -> Result<VerifiedCheckpoint, Error> {
    if policy.quorum == 0 || policy.quorum > witnesses.len() {
        return Err(Error::InvalidPolicy);
    }
    for (i, w) in witnesses.iter().enumerate() {
        if !valid_key_name(w.name)
            || witnesses[..i]
                .iter()
                .any(|o| o.name == w.name || o.public_key == w.public_key)
        {
            return Err(Error::InvalidPolicy);
        }
    }
    if log_key.name != cp.origin {
        return Err(Error::OriginMismatch);
    }
    // Log signature: type 0x01, name == origin, 64-byte payload
    // over the exact body bytes.
    let log_id = key_id(log_key.name, 0x01, &log_key.public_key);
    let mut log_ok = false;
    for line in &cp.signatures {
        if line.name == log_key.name && line.key_id == log_id {
            let sig: [u8; 64] = line
                .payload
                .as_slice()
                .try_into()
                .map_err(|_| Error::LogSignatureInvalid)?;
            verify_ed25519_strict(&log_key.public_key, cp.body.as_bytes(), &sig)
                .map_err(|_| Error::LogSignatureInvalid)?;
            log_ok = true;
        }
    }
    if !log_ok {
        return Err(Error::LogSignatureInvalid);
    }
    // Witness cosignatures: type 0x04, payload is the 72-byte
    // timestamped_signature (u64 BE time || 64-byte signature)
    // over "cosignature/v1\ntime <ts>\n" || body.
    let mut names: Vec<String> = Vec::new();
    let mut times: Vec<u64> = Vec::new();
    for w in witnesses {
        let wid = key_id(w.name, 0x04, &w.public_key);
        let mut counted: Option<u64> = None;
        for line in cp.signatures.iter().filter(|l| l.name == w.name) {
            if line.key_id != wid {
                // A line claiming a configured witness name under
                // an unknown key ID is an impersonation attempt,
                // not an unknown signature to ignore.
                return Err(Error::WitnessSignatureInvalid);
            }
            if line.payload.len() != 72 {
                return Err(Error::WitnessSignatureInvalid);
            }
            let ts = u64::from_be_bytes(line.payload[..8].try_into().unwrap());
            let sig: [u8; 64] = line.payload[8..].try_into().unwrap();
            let message = format!("cosignature/v1\ntime {ts}\n{}", cp.body);
            verify_ed25519_strict(&w.public_key, message.as_bytes(), &sig)
                .map_err(|_| Error::WitnessSignatureInvalid)?;
            if ts > policy.now_unix.saturating_add(policy.max_future_skew_secs) {
                return Err(Error::WitnessSignatureInvalid);
            }
            if let Some(max_age) = policy.max_cosignature_age_secs {
                if ts < policy.now_unix.saturating_sub(max_age) {
                    return Err(Error::WitnessSignatureInvalid);
                }
            }
            counted = Some(ts);
        }
        if let Some(ts) = counted {
            names.push(String::from(w.name));
            times.push(ts);
        }
    }
    if names.len() < policy.quorum {
        return Err(Error::QuorumNotMet {
            have: names.len(),
            need: policy.quorum,
        });
    }
    Ok(VerifiedCheckpoint {
        origin: cp.origin.clone(),
        tree_size: cp.tree_size,
        root_hash: cp.root_hash,
        witnesses: names,
        cosignature_times: times,
    })
}

/// Parse and verify a checkpoint: log signature plus at least
/// `policy.quorum` distinct configured witnesses. Signature lines
/// from unconfigured names are ignored (signed-note rule); lines
/// claiming a configured name that fail verification are a hard
/// error.
pub fn verify_checkpoint(
    text: &str,
    log_key: &VerifierKey<'_>,
    witnesses: &[VerifierKey<'_>],
    policy: &QuorumPolicy,
) -> Result<VerifiedCheckpoint, Error> {
    verify_parsed(&parse_checkpoint(text)?, log_key, witnesses, policy)
}

/// Verify a new checkpoint as the successor of a previously
/// verified one: same origin, no rollback, no split view, and an
/// RFC 6962 consistency proof connecting the roots (empty proof
/// only for the identical checkpoint). Quorum is checked on the
/// new checkpoint exactly as in [`verify_checkpoint`].
pub fn verify_transition(
    previous: &VerifiedCheckpoint,
    text: &str,
    consistency_proof: &[[u8; 32]],
    log_key: &VerifierKey<'_>,
    witnesses: &[VerifierKey<'_>],
    policy: &QuorumPolicy,
) -> Result<VerifiedCheckpoint, Error> {
    let next = verify_checkpoint(text, log_key, witnesses, policy)?;
    if next.origin != previous.origin {
        return Err(Error::OriginMismatch);
    }
    verify_consistency(
        previous.tree_size,
        &previous.root_hash,
        next.tree_size,
        &next.root_hash,
        consistency_proof,
    )?;
    Ok(next)
}
