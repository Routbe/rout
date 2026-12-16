//! Signed profile/link statements anchored in a transparency log.
//!
//! A profile (or link set) update is a canonical, length-prefixed
//! statement signed by the profile key. Only hashes go into the public
//! log: `profile-anchor` / `link-anchor` entries commit to
//! (handle-hash, content-hash, sequence, previous-hash), so the log
//! proves *that* a signed version existed at a position in history and
//! that history was not rewritten, without publishing profile content.
//! This mirrors the existing allowlist discipline in
//! `src/lib/transparency/tlog.ts` (fixed fields, no free text) and its
//! RFC 6962 hashing; wiring these two entry types into that engine is a
//! separate, separately-approved step — this PoC proves the format.
//!
//! Checkpoint body follows C2SP tlog-checkpoint: origin line, tree size
//! line, base64 root line. Full signed-note signature lines and witness
//! cosignatures are produced by the existing TS engine; here the body is
//! Ed25519-signed directly to prove the anchor chain end to end.

use crate::{b64_encode, hex, sha256};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// What is being anchored. Links and profiles share the mechanism; the
/// domain string keeps signatures non-transferable between the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorKind {
    Profile,
    LinkSet,
}

impl AnchorKind {
    pub fn domain(self) -> &'static str {
        match self {
            AnchorKind::Profile => "rout-profile-anchor:v1",
            AnchorKind::LinkSet => "rout-link-anchor:v1",
        }
    }
    pub fn entry_type(self) -> &'static str {
        match self {
            AnchorKind::Profile => "profile-anchor",
            AnchorKind::LinkSet => "link-anchor",
        }
    }
}

/// One signed version of a profile / link set. `seq` starts at 1 and
/// `prev_hash` chains to the previous statement hash (zero hash for the
/// genesis version), so a rollback to an older signed version is
/// detectable by anyone holding the latest anchored hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedStatement {
    pub kind: AnchorKind,
    /// SHA-256 of the normalised handle (never the handle itself in the log).
    pub handle_hash: [u8; 32],
    /// SHA-256 of the canonical profile/link-set content.
    pub content_hash: [u8; 32],
    pub seq: u64,
    pub prev_hash: [u8; 32],
}

impl SignedStatement {
    /// Canonical signing bytes: domain + length-prefixed fields, the same
    /// discipline as the audit-chain v2 formula. No field can smuggle a
    /// boundary.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut field = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        };
        field(self.kind.domain().as_bytes());
        field(&self.handle_hash);
        field(&self.content_hash);
        field(&self.seq.to_be_bytes());
        field(&self.prev_hash);
        out
    }

    pub fn statement_hash(&self) -> [u8; 32] {
        sha256(&self.signing_bytes())
    }

    pub fn sign(&self, key: &SigningKey) -> Signature {
        key.sign(&self.signing_bytes())
    }

    /// Strict RFC 8032 verification (rejects small-order / malleable
    /// encodings that ZIP-215 verifiers accept).
    pub fn verify(&self, key: &VerifyingKey, sig: &Signature) -> bool {
        key.verify_strict(&self.signing_bytes(), sig).is_ok()
    }

    /// The exact transparency-log entry bytes. Fixed fields, hex only:
    /// no user data, no free text, nothing low-entropy beyond the
    /// handle hash (handles are public identifiers by design).
    pub fn log_entry(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}",
            self.kind.entry_type(),
            hex(&self.handle_hash),
            hex(&self.content_hash),
            self.seq,
            hex(&self.statement_hash()),
        )
        .into_bytes()
    }
}

/// RFC 6962 leaf hash: `H(0x00 || entry)`.
pub fn leaf_hash(entry: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(entry.len() + 1);
    buf.push(0x00);
    buf.extend_from_slice(entry);
    sha256(&buf)
}

/// RFC 6962 node hash: `H(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..].copy_from_slice(right);
    sha256(&buf)
}

/// In-memory append-only Merkle tree (PoC: O(n) root recomputation, same
/// honest limit as the TS engine; the persisted tlog-tiles store is the
/// production step).
#[derive(Default)]
pub struct MerkleLog {
    leaves: Vec<[u8; 32]>,
}

impl MerkleLog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.leaves.len()
    }
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }
    /// Append an entry; returns its index.
    pub fn append(&mut self, entry: &[u8]) -> usize {
        self.leaves.push(leaf_hash(entry));
        self.leaves.len() - 1
    }
    pub fn root(&self) -> [u8; 32] {
        merkle_root(&self.leaves)
    }
    /// RFC 6962 §2.1.1 audit path for `index`.
    pub fn inclusion_proof(&self, index: usize) -> Option<Vec<[u8; 32]>> {
        if index >= self.leaves.len() {
            return None;
        }
        let mut proof = Vec::new();
        audit_path(index, &self.leaves, &mut proof);
        Some(proof)
    }
    /// C2SP tlog-checkpoint body for the current tree.
    pub fn checkpoint_body(&self, origin: &str) -> String {
        format!(
            "{origin}\n{}\n{}\n",
            self.leaves.len(),
            b64_encode(&self.root())
        )
    }
    pub fn sign_checkpoint(&self, origin: &str, key: &SigningKey) -> (String, Signature) {
        let body = self.checkpoint_body(origin);
        let sig = key.sign(body.as_bytes());
        (body, sig)
    }
}

fn largest_power_of_two_below(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256(b""),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_below(n);
            node_hash(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

fn audit_path(index: usize, leaves: &[[u8; 32]], proof: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_below(n);
    if index < k {
        audit_path(index, &leaves[..k], proof);
        proof.push(merkle_root(&leaves[k..]));
    } else {
        audit_path(index - k, &leaves[k..], proof);
        proof.push(merkle_root(&leaves[..k]));
    }
}

/// Verify an inclusion proof per RFC 9162 §2.1.3.2.
pub fn verify_inclusion(
    entry: &[u8],
    index: usize,
    tree_size: usize,
    proof: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if index >= tree_size {
        return false;
    }
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    let mut r = leaf_hash(entry);
    for p in proof {
        if sn == 0 {
            return false;
        }
        if !fn_.is_multiple_of(2) || fn_ == sn {
            r = node_hash(p, &r);
            while fn_.is_multiple_of(2) && fn_ != 0 {
                fn_ /= 2;
                sn /= 2;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ /= 2;
        sn /= 2;
    }
    sn == 0 && crate::ct_eq(&r, expected_root)
}

/// Verify a signed checkpoint body and return (tree_size, root).
pub fn verify_checkpoint(
    body: &str,
    origin: &str,
    key: &VerifyingKey,
    sig: &Signature,
) -> Option<(usize, [u8; 32])> {
    key.verify(body.as_bytes(), sig).ok()?;
    let mut lines = body.lines();
    if lines.next()? != origin {
        return None;
    }
    let size: usize = lines.next()?.parse().ok()?;
    let root_vec = crate::b64_decode(lines.next()?)?;
    let root: [u8; 32] = root_vec.try_into().ok()?;
    if lines.next().is_some() {
        return None;
    }
    Some((size, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stmt(seq: u64, prev: [u8; 32], content: &[u8]) -> SignedStatement {
        SignedStatement {
            kind: AnchorKind::Profile,
            handle_hash: sha256(b"jona"),
            content_hash: sha256(content),
            seq,
            prev_hash: prev,
        }
    }

    #[test]
    fn signed_statement_roundtrip_and_tamper() {
        let key = SigningKey::from_bytes(&[9u8; 32]); // TEST ONLY
        let s = stmt(1, [0u8; 32], b"profile-v1");
        let sig = s.sign(&key);
        assert!(s.verify(&key.verifying_key(), &sig));
        // Content swap, seq bump and kind swap all break verification:
        // signatures are bound to every field and to the domain.
        assert!(!stmt(1, [0u8; 32], b"profile-evil").verify(&key.verifying_key(), &sig));
        assert!(!stmt(2, [0u8; 32], b"profile-v1").verify(&key.verifying_key(), &sig));
        let mut as_links = s.clone();
        as_links.kind = AnchorKind::LinkSet;
        assert!(!as_links.verify(&key.verifying_key(), &sig));
    }

    #[test]
    fn anchored_chain_inclusion_and_checkpoint() {
        let profile_key = SigningKey::from_bytes(&[9u8; 32]); // TEST ONLY
        let log_key = SigningKey::from_bytes(&[11u8; 32]); // TEST ONLY
        let mut log = MerkleLog::new();
        let mut prev = [0u8; 32];
        let mut entries = Vec::new();
        for seq in 1..=5u64 {
            let s = stmt(seq, prev, format!("profile-v{seq}").as_bytes());
            assert!(s.verify(&profile_key.verifying_key(), &s.sign(&profile_key)));
            prev = s.statement_hash();
            let entry = s.log_entry();
            log.append(&entry);
            entries.push(entry);
        }
        let (body, sig) = log.sign_checkpoint("rout.be/log", &log_key);
        let (size, root) =
            verify_checkpoint(&body, "rout.be/log", &log_key.verifying_key(), &sig).unwrap();
        assert_eq!(size, 5);
        assert_eq!(root, log.root());
        for (i, entry) in entries.iter().enumerate() {
            let proof = log.inclusion_proof(i).unwrap();
            assert!(verify_inclusion(entry, i, size, &proof, &root), "index {i}");
            // Wrong index / tampered entry must fail.
            assert!(!verify_inclusion(
                entry,
                (i + 1) % size,
                size,
                &proof,
                &root
            ));
            assert!(!verify_inclusion(
                b"profile-anchor|evil",
                i,
                size,
                &proof,
                &root
            ));
        }
        // Checkpoint for a different origin or with a flipped size fails.
        assert!(
            verify_checkpoint(&body, "evil.example/log", &log_key.verifying_key(), &sig).is_none()
        );
        let forged = body.replacen("\n5\n", "\n6\n", 1);
        assert!(
            verify_checkpoint(&forged, "rout.be/log", &log_key.verifying_key(), &sig).is_none()
        );
    }

    #[test]
    fn inclusion_proofs_exhaustive_small_trees() {
        for n in 1..=64usize {
            let mut log = MerkleLog::new();
            let entries: Vec<Vec<u8>> = (0..n).map(|i| format!("entry-{i}").into_bytes()).collect();
            for e in &entries {
                log.append(e);
            }
            let root = log.root();
            for (i, e) in entries.iter().enumerate() {
                let proof = log.inclusion_proof(i).unwrap();
                assert!(verify_inclusion(e, i, n, &proof, &root), "n={n} i={i}");
                // Truncated proof must fail (except the single-leaf tree).
                if !proof.is_empty() {
                    assert!(!verify_inclusion(e, i, n, &proof[..proof.len() - 1], &root));
                }
            }
        }
        // Empty-tree root is H("") per RFC 6962.
        assert_eq!(MerkleLog::new().root(), sha256(b""));
    }
}
