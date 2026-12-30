//! RFC 6962 transparency-log hashing/proofs + C2SP checkpoint parsing.
//! ROUT / Delplanche. Zero-allocation, bounded proof length.

use sha2::{Digest, Sha256};

use crate::policy::PolicyError;

/// Max audit/consistency path length accepted (tree size < 2^64, path
/// length is O(log n); 64 is a hard cap, longer proofs are rejected).
pub const MAX_PROOF_NODES: usize = 64;

pub fn leaf_hash(leaf_data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf_data);
    h.finalize().into()
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// RFC 6962 §2.1.3.2 inclusion proof verification.
pub fn verify_inclusion(
    leaf: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if tree_size == 0 || leaf_index >= tree_size || proof.len() > MAX_PROOF_NODES {
        return false;
    }
    let mut fn_ = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf;
    let mut i = 0;
    while i < proof.len() {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(&proof[i], &r);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, &proof[i]);
        }
        fn_ >>= 1;
        sn >>= 1;
        i += 1;
    }
    sn == 0 && &r == root
}

/// RFC 6962 §2.1.4.2 consistency proof verification: proves the tree of
/// `old_size` with `old_root` is a prefix of the tree of `new_size` with
/// `new_root`. This is the anti-rollback/anti-equivocation binding: a log
/// (or compromised web/DB tier relaying it) cannot present a forked or
/// shrunken checkpoint that still verifies against a previously seen root.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    proof: &[[u8; 32]],
    old_root: &[u8; 32],
    new_root: &[u8; 32],
) -> bool {
    if old_size == 0 || old_size >= new_size || proof.len() > MAX_PROOF_NODES {
        return false;
    }
    if proof.is_empty() {
        return false;
    }
    let mut fn_ = old_size - 1;
    let mut sn = new_size - 1;
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    // RFC 6962 §2.1.4.2 step 2: if old_size is an exact power of two, the
    // old root itself is prepended to the proof path.
    let old_is_pow2 = old_size & (old_size - 1) == 0;
    let (mut fr, mut sr, mut i) = if old_is_pow2 {
        (*old_root, *old_root, 0)
    } else {
        (proof[0], proof[0], 1)
    };
    while i < proof.len() {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(&proof[i], &fr);
            sr = node_hash(&proof[i], &sr);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, &proof[i]);
        }
        fn_ >>= 1;
        sn >>= 1;
        i += 1;
    }
    sn == 0 && &fr == old_root && &sr == new_root
}

// ---------------------------------------------------------------------------
// C2SP tlog-checkpoint text format (bounded, zero-alloc):
//   <origin>\n<tree size decimal>\n<base64 root hash>\n[extension lines]\n
//   \n<signature lines: "— <name> <base64>">
// Signature *cryptography* is verified by the witness/log key layer; this
// parser guarantees canonical shape so a relay cannot smuggle a second
// size/root past a verifier that reads a different line than the signer.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint<'a> {
    pub origin: &'a [u8],
    pub tree_size: u64,
    pub root: [u8; 32],
    pub signature_lines: usize,
}

const MAX_CHECKPOINT_BYTES: usize = 4096;

fn b64_decode_32(s: &[u8]) -> Option<[u8; 32]> {
    // Canonical base64 of 32 bytes is exactly 44 chars ending in '='.
    if s.len() != 44 || s[43] != b'=' {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    let mut i = 0;
    let mut o = 0;
    while i < 40 {
        let n =
            (val(s[i])? << 18) | (val(s[i + 1])? << 12) | (val(s[i + 2])? << 6) | val(s[i + 3])?;
        out[o] = (n >> 16) as u8;
        out[o + 1] = (n >> 8) as u8;
        out[o + 2] = n as u8;
        i += 4;
        o += 3;
    }
    // Final group: 3 chars + '=' -> 2 bytes; low 2 bits must be zero
    // (canonical encoding, no malleability).
    let a = val(s[40])?;
    let b = val(s[41])?;
    let c = val(s[42])?;
    if c & 0b11 != 0 {
        return None;
    }
    let n = (a << 18) | (b << 12) | (c << 6);
    out[30] = (n >> 16) as u8;
    out[31] = (n >> 8) as u8;
    Some(out)
}

pub fn parse_c2sp_checkpoint(buf: &[u8]) -> Result<Checkpoint<'_>, PolicyError> {
    if buf.len() > MAX_CHECKPOINT_BYTES || buf.is_empty() {
        return Err(PolicyError::TooLarge);
    }
    // No CR, no NUL, no trailing partial line games: must end with \n.
    if buf[buf.len() - 1] != b'\n' {
        return Err(PolicyError::Truncated);
    }
    let mut lines: [&[u8]; 64] = [&[]; 64];
    let mut nlines = 0usize;
    let mut start = 0usize;
    let mut i = 0;
    while i < buf.len() {
        let b = buf[i];
        if b == b'\r' || b == 0 {
            return Err(PolicyError::CheckpointProofInvalid);
        }
        if b == b'\n' {
            if nlines >= 64 {
                return Err(PolicyError::TooLarge);
            }
            lines[nlines] = &buf[start..i];
            nlines += 1;
            start = i + 1;
        }
        i += 1;
    }
    if nlines < 5 {
        return Err(PolicyError::Truncated);
    }
    let origin = lines[0];
    if origin.is_empty() || origin.len() > 255 {
        return Err(PolicyError::CheckpointProofInvalid);
    }
    // Tree size: decimal, no leading zeros (except "0"), no sign/space.
    let size_line = lines[1];
    if size_line.is_empty() || size_line.len() > 20 {
        return Err(PolicyError::CheckpointProofInvalid);
    }
    if size_line.len() > 1 && size_line[0] == b'0' {
        return Err(PolicyError::CheckpointProofInvalid);
    }
    let mut tree_size: u64 = 0;
    for &b in size_line {
        if !b.is_ascii_digit() {
            return Err(PolicyError::CheckpointProofInvalid);
        }
        tree_size = tree_size
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(PolicyError::CheckpointProofInvalid)?;
    }
    let root = b64_decode_32(lines[2]).ok_or(PolicyError::CheckpointProofInvalid)?;
    // Extension lines until the blank separator; then >=1 signature line,
    // each starting with the C2SP em-dash marker "— " (U+2014 + space).
    let mut idx = 3;
    while idx < nlines && !lines[idx].is_empty() {
        idx += 1;
    }
    if idx >= nlines {
        return Err(PolicyError::Truncated);
    }
    let mut signature_lines = 0usize;
    let mut j = idx + 1;
    while j < nlines {
        let line = lines[j];
        if line.len() < 5 || &line[..4] != "— ".as_bytes() {
            return Err(PolicyError::CheckpointProofInvalid);
        }
        signature_lines += 1;
        j += 1;
    }
    if signature_lines == 0 {
        return Err(PolicyError::Truncated);
    }
    Ok(Checkpoint {
        origin,
        tree_size,
        root,
        signature_lines,
    })
}
