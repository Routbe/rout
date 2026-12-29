//! RFC 6962 Merkle transparency log for edition hashes.
//!
//! Every published edition hash is a leaf. Readers (and auditors) can
//! verify, against a signed tree head obtained out of band:
//!
//! - **Inclusion**: this edition is in the log at index `i` of `n` leaves.
//! - **Consistency**: the log at size `m` is a prefix of the log at size
//!   `n` (append-only; nothing was rewritten or removed).
//!
//! Hashing follows RFC 6962 §2.1 exactly: leaf hash
//! `SHA256(0x00 || leaf)`, node hash `SHA256(0x01 || left || right)`,
//! empty-tree root `SHA256("")`, and the unbalanced split at the largest
//! power of two strictly below `n`.

use crate::sha256::sha256;

/// Leaf hash: `SHA256(0x00 || data)`.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + data.len());
    buf.push(0x00);
    buf.extend_from_slice(data);
    sha256(&buf)
}

/// Node hash: `SHA256(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

/// Largest power of two strictly less than `n` (for `n >= 2`).
fn split_point(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// Merkle Tree Hash of a slice of leaf *hashes* (RFC 6962 MTH over the
/// leaf-hash list). Empty slice hashes to `SHA256("")`.
#[must_use]
pub fn merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => sha256(&[]),
        1 => leaf_hashes[0],
        n => {
            let k = split_point(n);
            node_hash(
                &merkle_root(&leaf_hashes[..k]),
                &merkle_root(&leaf_hashes[k..]),
            )
        }
    }
}

/// An append-only log of edition hashes, in memory. Persistence and
/// signed tree heads belong to the host; this type is the proof engine.
#[derive(Debug, Default, Clone)]
pub struct TransparencyLog {
    leaf_hashes: Vec<[u8; 32]>,
}

impl TransparencyLog {
    /// Empty log.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            leaf_hashes: Vec::new(),
        }
    }

    /// Append an edition hash (the raw 32 bytes, hashed as a leaf).
    /// Returns the leaf index.
    pub fn append(&mut self, edition_hash: &[u8; 32]) -> usize {
        self.leaf_hashes.push(leaf_hash(edition_hash));
        self.leaf_hashes.len() - 1
    }

    /// Number of leaves.
    #[must_use]
    pub fn len(&self) -> usize {
        self.leaf_hashes.len()
    }

    /// Whether the log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaf_hashes.is_empty()
    }

    /// Current Merkle root.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        merkle_root(&self.leaf_hashes)
    }

    /// Root of the first `n` leaves (a historical tree head), if `n`
    /// does not exceed the current size.
    #[must_use]
    pub fn root_at(&self, n: usize) -> Option<[u8; 32]> {
        (n <= self.leaf_hashes.len()).then(|| merkle_root(&self.leaf_hashes[..n]))
    }

    /// Inclusion proof (audit path) for leaf `index` in the current tree.
    #[must_use]
    pub fn inclusion_proof(&self, index: usize) -> Option<Vec<[u8; 32]>> {
        if index >= self.leaf_hashes.len() {
            return None;
        }
        let mut path = Vec::new();
        audit_path(index, &self.leaf_hashes, &mut path);
        Some(path)
    }

    /// Consistency proof between tree sizes `first` and current size
    /// (RFC 6962 §2.1.2). `first == 0` or `first == len` yields an empty
    /// proof, which verifies trivially.
    #[must_use]
    pub fn consistency_proof(&self, first: usize) -> Option<Vec<[u8; 32]>> {
        let second = self.leaf_hashes.len();
        if first > second {
            return None;
        }
        if first == 0 || first == second {
            return Some(Vec::new());
        }
        let mut proof = Vec::new();
        subproof(first, &self.leaf_hashes, true, &mut proof);
        Some(proof)
    }
}

fn audit_path(index: usize, leaves: &[[u8; 32]], path: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = split_point(n);
    if index < k {
        audit_path(index, &leaves[..k], path);
        path.push(merkle_root(&leaves[k..]));
    } else {
        audit_path(index - k, &leaves[k..], path);
        path.push(merkle_root(&leaves[..k]));
    }
}

/// RFC 6962 SUBPROOF(m, `D_n`, b).
fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool, proof: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if m == n {
        if !complete {
            proof.push(merkle_root(leaves));
        }
        return;
    }
    let k = split_point(n);
    if m <= k {
        subproof(m, &leaves[..k], complete, proof);
        proof.push(merkle_root(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, proof);
        proof.push(merkle_root(&leaves[..k]));
    }
}

/// Verify an inclusion proof: `leaf` (raw leaf data, e.g. an edition
/// hash) at `index` in a tree of `tree_size` leaves with root `root`.
#[must_use]
pub fn verify_inclusion(
    leaf_data: &[u8],
    index: usize,
    tree_size: usize,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if index >= tree_size {
        return false;
    }
    // RFC 6962 §2.1.1 verification, iterative form.
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    let mut r = leaf_hash(leaf_data);
    for node in proof {
        if sn == 0 {
            return false; // proof too long
        }
        if fn_ % 2 == 1 || fn_ == sn {
            r = node_hash(node, &r);
            while fn_ % 2 == 0 && fn_ != 0 {
                fn_ /= 2;
                sn /= 2;
            }
        } else {
            r = node_hash(&r, node);
        }
        fn_ /= 2;
        sn /= 2;
    }
    sn == 0 && &r == root
}

/// Verify a consistency proof between (`first_size`, `first_root`) and
/// (`second_size`, `second_root`) per RFC 6962 §2.1.4.2.
#[must_use]
pub fn verify_consistency(
    first_size: usize,
    first_root: &[u8; 32],
    second_size: usize,
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if first_size > second_size {
        return false;
    }
    if first_size == second_size {
        return proof.is_empty() && first_root == second_root;
    }
    if first_size == 0 {
        return proof.is_empty() && *first_root == sha256(&[]);
    }
    // Step 1: if first_size is an exact power of two, prepend first_root.
    let mut nodes: Vec<[u8; 32]> = Vec::with_capacity(proof.len() + 1);
    if first_size.is_power_of_two() {
        nodes.push(*first_root);
    }
    nodes.extend_from_slice(proof);
    if nodes.is_empty() {
        return false;
    }
    // Step 2/3: fn/sn walk.
    let mut fn_ = first_size - 1;
    let mut sn = second_size - 1;
    while fn_ % 2 == 1 {
        fn_ /= 2;
        sn /= 2;
    }
    let mut fr = nodes[0];
    let mut sr = nodes[0];
    for node in &nodes[1..] {
        if sn == 0 {
            return false;
        }
        if fn_ % 2 == 1 || fn_ == sn {
            fr = node_hash(node, &fr);
            sr = node_hash(node, &sr);
            while fn_ % 2 == 0 && fn_ != 0 {
                fn_ /= 2;
                sn /= 2;
            }
        } else {
            sr = node_hash(&sr, node);
        }
        fn_ /= 2;
        sn /= 2;
    }
    sn == 0 && &fr == first_root && &sr == second_root
}
