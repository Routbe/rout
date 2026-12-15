//! PAdES-LTA / ERS primitives, consolidated from
//! `src/lib/evidence/ers.ts` (RFC 4998), `src/lib/evidence/rfc3161.ts`
//! (hash algorithms/OIDs) and `src/lib/sign/pades/hybrid-lta.ts` +
//! `der.ts` (hybrid Ed25519+ML-DSA-65 profile, DER reader).
//!
//! What moves here: real SHA-256/384/512 digests, the ERS reduced
//! hash-tree build/verify walk and both renewal imprints, the strict
//! DER TLV reader (definite lengths only, no high-tag numbers, no
//! trailing data), DER SET sorting for signed attributes, and the
//! hybrid-signer policy (exactly one Ed25519 + one ML-DSA-65 signer,
//! both timestamped, SPKI-pinned — a classical-only CMS is a
//! downgrade and is refused). CMS/PDF plumbing, TSA trust and
//! signature primitives stay with the caller, exactly as the TS
//! honest-scope note states: this is the profile engine, not a
//! qualified-signature service.

use alloc::vec::Vec;

use crate::hash::{sha256, sha384, sha512};

/// Hash algorithms of the ROUT evidence profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl HashAlgorithm {
    /// Digest length in bytes (mirror of TS `HASH_LENGTHS`).
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Algorithm OID (mirror of TS `HASH_OIDS`).
    pub const fn oid(self) -> &'static str {
        match self {
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }

    /// Algorithm for an OID, if in profile. Unknown algorithms are
    /// refused, never negotiated down.
    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            "2.16.840.1.101.3.4.2.1" => Some(Self::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(Self::Sha384),
            "2.16.840.1.101.3.4.2.3" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Digest `data` under this algorithm.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha256(data).to_vec(),
            Self::Sha384 => sha384(data).to_vec(),
            Self::Sha512 => sha512(data).to_vec(),
        }
    }
}

/// Evidence-profile refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceError {
    /// Hash-tree shape/membership violation.
    BadTree,
    /// DER structure violation.
    BadDer,
    /// Message-imprint length does not match the algorithm.
    BadImprint,
    /// Hybrid signer set is not exactly Ed25519 + ML-DSA-65, both
    /// timestamped and SPKI-pinned (downgrade refused).
    BadSignerSet,
}

/// Binary-sort hashes (RFC 4998 sibling ordering: lexicographic by
/// bytes, shorter first on a common prefix).
pub fn sort_hashes(hashes: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut sorted = hashes.to_vec();
    sorted.sort();
    sorted
}

/// H(sorted concatenation) — one ERS tree node.
pub fn hash_list(alg: HashAlgorithm, hashes: &[Vec<u8>]) -> Vec<u8> {
    let sorted = sort_hashes(hashes);
    let mut joined = Vec::with_capacity(sorted.iter().map(Vec::len).sum());
    for hash in &sorted {
        joined.extend_from_slice(hash);
    }
    alg.digest(&joined)
}

/// Reduced hash tree: partial lists, leaf level first.
pub type ReducedHashTree = Vec<Vec<Vec<u8>>>;

/// Maximum partial-list size accepted on verify (mirror of TS).
pub const MAX_PARTIAL_LIST: usize = 1024;

/// Build a reduced hash tree proving `leaf_hashes[leaf_index]`
/// (binary tree, pairs grouped, unpaired hash promoted unchanged).
/// Returns (partial lists leaf-first, root to timestamp).
/// Byte-identical to TS `buildReducedHashTree`.
pub fn build_reduced_hash_tree(
    alg: HashAlgorithm,
    leaf_hashes: &[Vec<u8>],
    leaf_index: usize,
) -> Result<(ReducedHashTree, Vec<u8>), EvidenceError> {
    if leaf_hashes.is_empty() || leaf_index >= leaf_hashes.len() {
        return Err(EvidenceError::BadTree);
    }
    if leaf_hashes.iter().any(|h| h.len() != alg.byte_len()) {
        return Err(EvidenceError::BadTree);
    }
    if leaf_hashes.len() == 1 {
        return Ok((
            alloc::vec![alloc::vec![leaf_hashes[0].clone()]],
            leaf_hashes[0].clone(),
        ));
    }
    let mut partials: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut level: Vec<Vec<u8>> = leaf_hashes.to_vec();
    let mut index = leaf_index;
    while level.len() > 1 {
        let group_start = index - (index % 2);
        let group: Vec<Vec<u8>> =
            level[group_start..core::cmp::min(group_start + 2, level.len())].to_vec();
        if partials.is_empty() {
            partials.push(sort_hashes(&group));
        } else {
            let siblings: Vec<Vec<u8>> = group
                .iter()
                .enumerate()
                .filter(|(i, _)| group_start + i != index)
                .map(|(_, h)| h.clone())
                .collect();
            partials.push(sort_hashes(&siblings));
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 1 {
                next.push(pair[0].clone());
            } else {
                next.push(hash_list(alg, pair));
            }
        }
        index /= 2;
        level = next;
    }
    Ok((partials, level[0].clone()))
}

/// Walk a reduced hash tree from `leaf_hash` to the root (RFC 4998
/// §4.3): the leaf must be a member of the first partial list, each
/// computed parent combines with its sibling list. Membership
/// comparisons are constant-time over equal-length hashes.
/// Byte-identical outcomes to TS `reducedHashTreeRoot`.
pub fn reduced_hash_tree_root(
    alg: HashAlgorithm,
    leaf_hash: &[u8],
    reduced: &[Vec<Vec<u8>>],
) -> Result<Vec<u8>, EvidenceError> {
    if leaf_hash.len() != alg.byte_len() {
        return Err(EvidenceError::BadTree);
    }
    if reduced.is_empty() {
        return Ok(leaf_hash.to_vec());
    }
    let mut current = leaf_hash.to_vec();
    for (level, partial) in reduced.iter().enumerate() {
        if partial.len() > MAX_PARTIAL_LIST || partial.iter().any(|h| h.len() != alg.byte_len()) {
            return Err(EvidenceError::BadTree);
        }
        let member = partial.iter().any(|h| crate::ct_eq(h, &current));
        if level == 0 {
            if !member {
                return Err(EvidenceError::BadTree);
            }
            if partial.len() > 1 {
                current = hash_list(alg, partial);
            }
        } else if partial.is_empty() {
            // Promoted node: carries upward unchanged.
            continue;
        } else if member {
            current = hash_list(alg, partial);
        } else {
            let mut with_current = partial.clone();
            with_current.push(current);
            current = hash_list(alg, &with_current);
        }
    }
    Ok(current)
}

/// Timestamp-renewal imprint (RFC 4998 §5.2): hash of the previous
/// ArchiveTimeStamp's timeStamp content, same algorithm, same chain.
pub fn timestamp_renewal_imprint(alg: HashAlgorithm, previous_timestamp_der: &[u8]) -> Vec<u8> {
    alg.digest(previous_timestamp_der)
}

/// Hash-tree-renewal imprint (RFC 4998 §5.3):
/// H'(sorted(H'(data), H'(previous ArchiveTimeStampSequence DER)))
/// under the new algorithm, starting a new chain.
pub fn hash_tree_renewal_imprint(
    new_alg: HashAlgorithm,
    data: &[u8],
    previous_sequence_der: &[u8],
) -> Vec<u8> {
    hash_list(
        new_alg,
        &[new_alg.digest(data), new_alg.digest(previous_sequence_der)],
    )
}

// --- strict DER TLV reader (mirror of der.ts `read`/`parse`) ----------

/// One DER element: tag octet, header length, content length, and
/// the offset it was read at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerNode {
    /// Identifier octet (class | constructed | number < 31).
    pub tag: u8,
    /// Offset of the identifier octet.
    pub start: usize,
    /// Identifier + length octets.
    pub header_len: usize,
    /// Content length.
    pub len: usize,
}

impl DerNode {
    /// Content bytes of this node within `bytes`.
    pub fn content<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[self.start + self.header_len..self.start + self.header_len + self.len]
    }
    /// Whole encoding of this node within `bytes`.
    pub fn raw<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[self.start..self.start + self.header_len + self.len]
    }
    /// Total encoded length.
    pub fn total_len(&self) -> usize {
        self.header_len + self.len
    }
}

/// Read one DER element at `at`: definite lengths only (indefinite
/// refused), length-of-length at most 4, no high-tag numbers,
/// content must fit. Non-minimal length encodings are refused —
/// DER (X.690) requires the shortest form, and accepting long forms
/// is how parser differentials start. (The TS reader accepts them;
/// refusing is fail-closed for verification.)
pub fn der_read(bytes: &[u8], at: usize) -> Result<DerNode, EvidenceError> {
    if at + 2 > bytes.len() {
        return Err(EvidenceError::BadDer);
    }
    let tag = bytes[at];
    if tag & 0x1f == 0x1f {
        return Err(EvidenceError::BadDer);
    }
    let first_len = bytes[at + 1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || at + 2 + n > bytes.len() {
            return Err(EvidenceError::BadDer);
        }
        // DER minimal form: no leading zero length octet, and the
        // long form only for lengths >= 128.
        if bytes[at + 2] == 0 {
            return Err(EvidenceError::BadDer);
        }
        let mut len = 0usize;
        for i in 0..n {
            len = len * 256 + bytes[at + 2 + i] as usize;
        }
        if len < 128 {
            return Err(EvidenceError::BadDer);
        }
        (len, 2 + n)
    };
    if at + header_len + len > bytes.len() {
        return Err(EvidenceError::BadDer);
    }
    Ok(DerNode {
        tag,
        start: at,
        header_len,
        len,
    })
}

/// Parse exactly one top-level DER element covering the whole input
/// (trailing data refused).
pub fn der_parse(bytes: &[u8]) -> Result<DerNode, EvidenceError> {
    let node = der_read(bytes, 0)?;
    if node.total_len() != bytes.len() {
        return Err(EvidenceError::BadDer);
    }
    Ok(node)
}

/// Children of a constructed node; they must tile the content
/// exactly (no overrun, no gap).
pub fn der_children(bytes: &[u8], node: &DerNode) -> Result<Vec<DerNode>, EvidenceError> {
    if node.tag & 0x20 == 0 {
        return Err(EvidenceError::BadDer);
    }
    let mut out = Vec::new();
    let mut at = node.start + node.header_len;
    let end = at + node.len;
    while at < end {
        let child = der_read(bytes, at)?;
        at += child.total_len();
        out.push(child);
        if out.len() > 1024 {
            return Err(EvidenceError::BadDer);
        }
    }
    if at != end {
        return Err(EvidenceError::BadDer);
    }
    Ok(out)
}

/// Encode one DER TLV with minimal definite length.
pub fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        let mut len_bytes = Vec::new();
        let mut n = body.len();
        while n > 0 {
            len_bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        len_bytes.reverse();
        out.push(0x80 | len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(body);
    out
}

/// DER SET OF sorting (X.690 §11.6): encodings sorted as octet
/// strings, shorter first on a common prefix — the signed-attributes
/// order CMS requires (mirror of TS `sortDer`).
pub fn der_sort_set(items: &[Vec<u8>]) -> Vec<Vec<u8>> {
    sort_hashes(items)
}

// --- hybrid PAdES-LTA signer policy ------------------------------------

/// Signer algorithms of the hybrid profile. Both are required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadesSignerAlgorithm {
    /// Classical Ed25519 leg.
    Ed25519,
    /// Post-quantum ML-DSA-65 leg.
    MlDsa65,
}

/// One signer's verified shape: algorithm, SPKI SHA-256 fingerprint
/// (hex), and whether its signature-time-stamp attribute verified.
#[derive(Debug, Clone, Copy)]
pub struct PadesSignerShape<'a> {
    /// Signer algorithm.
    pub algorithm: PadesSignerAlgorithm,
    /// Pinned SPKI fingerprint (lowercase hex SHA-256).
    pub spki_sha256_hex: &'a str,
    /// Signature timestamp present and verified (B-T).
    pub signature_timestamp_verified: bool,
}

/// Validate the hybrid signer set: exactly two signers, one Ed25519
/// and one ML-DSA-65, each SPKI-pinned in `trusted_spki_sha256_hex`
/// (constant-time fingerprint comparison) and each carrying a
/// verified signature timestamp. A classical-only or unstamped CMS
/// is a downgrade and is refused, never accepted at a lower level.
pub fn validate_hybrid_signers(
    signers: &[PadesSignerShape<'_>],
    trusted_spki_sha256_hex: &[&str],
) -> Result<(), EvidenceError> {
    if signers.len() != 2 {
        return Err(EvidenceError::BadSignerSet);
    }
    let has_ed = signers
        .iter()
        .any(|s| s.algorithm == PadesSignerAlgorithm::Ed25519);
    let has_pq = signers
        .iter()
        .any(|s| s.algorithm == PadesSignerAlgorithm::MlDsa65);
    if !has_ed || !has_pq {
        return Err(EvidenceError::BadSignerSet);
    }
    for signer in signers {
        if !signer.signature_timestamp_verified {
            return Err(EvidenceError::BadSignerSet);
        }
        let pinned = trusted_spki_sha256_hex
            .iter()
            .any(|trusted| crate::ct_eq(trusted.as_bytes(), signer.spki_sha256_hex.as_bytes()));
        if !pinned {
            return Err(EvidenceError::BadSignerSet);
        }
    }
    Ok(())
}

/// ByteRange digest check: the digest the CMS messageDigest
/// attribute must carry, with exact algorithm length.
pub fn byte_range_digest_ok(
    alg: HashAlgorithm,
    byte_range_bytes: &[u8],
    claimed_digest: &[u8],
) -> Result<bool, EvidenceError> {
    if claimed_digest.len() != alg.byte_len() {
        return Err(EvidenceError::BadImprint);
    }
    Ok(crate::ct_eq(&alg.digest(byte_range_bytes), claimed_digest))
}

/// Signature-timestamp imprint: H(signature value) under the profile
/// algorithm (what each signer's RFC 3161 token stamps).
pub fn signature_timestamp_imprint(alg: HashAlgorithm, signature: &[u8]) -> Vec<u8> {
    alg.digest(signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hex_encode;
    use alloc::vec;

    fn leaves() -> Vec<Vec<u8>> {
        [b"a".as_slice(), b"b", b"c", b"d"]
            .iter()
            .map(|d| HashAlgorithm::Sha256.digest(d))
            .collect()
    }

    #[test]
    fn ers_tree_build_and_verify_pinned() {
        let leaves = leaves();
        for index in 0..4 {
            let (partials, root) =
                build_reduced_hash_tree(HashAlgorithm::Sha256, &leaves, index).unwrap();
            assert_eq!(
                hex_encode(&root),
                "4c6aae040ffada3d02598207b8485fcbe161c03f4cb3f660e4d341e7496ff3b2"
            );
            let walked =
                reduced_hash_tree_root(HashAlgorithm::Sha256, &leaves[index], &partials).unwrap();
            assert_eq!(walked, root);
            // A leaf not in the tree cannot walk to the root.
            let foreign = HashAlgorithm::Sha256.digest(b"foreign");
            assert_eq!(
                reduced_hash_tree_root(HashAlgorithm::Sha256, &foreign, &partials).unwrap_err(),
                EvidenceError::BadTree
            );
        }
        // Single leaf: plain-timestamp form.
        let (partials, root) =
            build_reduced_hash_tree(HashAlgorithm::Sha256, &leaves[..1], 0).unwrap();
        assert_eq!(root, leaves[0]);
        assert_eq!(
            reduced_hash_tree_root(HashAlgorithm::Sha256, &leaves[0], &partials).unwrap(),
            root
        );
        // Odd count: promotion path (3 leaves).
        let (partials, root) =
            build_reduced_hash_tree(HashAlgorithm::Sha256, &leaves[..3], 2).unwrap();
        assert_eq!(
            reduced_hash_tree_root(HashAlgorithm::Sha256, &leaves[2], &partials).unwrap(),
            root
        );
        // Shape refusals.
        assert!(build_reduced_hash_tree(HashAlgorithm::Sha256, &[], 0).is_err());
        assert!(build_reduced_hash_tree(HashAlgorithm::Sha256, &leaves, 4).is_err());
        assert!(build_reduced_hash_tree(HashAlgorithm::Sha384, &leaves, 0).is_err());
    }

    #[test]
    fn renewal_imprints_pinned() {
        assert_eq!(
            hex_encode(&hash_tree_renewal_imprint(
                HashAlgorithm::Sha256,
                b"data",
                b"prev-sequence-der"
            )),
            "72c4800cd3a8258329d3bf3b11a19960c0c68acfe267c16321c5aff321d222fa"
        );
        assert_eq!(
            timestamp_renewal_imprint(HashAlgorithm::Sha256, b"token"),
            HashAlgorithm::Sha256.digest(b"token")
        );
        assert_eq!(
            HashAlgorithm::from_oid("2.16.840.1.101.3.4.2.2"),
            Some(HashAlgorithm::Sha384)
        );
        assert_eq!(HashAlgorithm::from_oid("1.3.14.3.2.26"), None); // SHA-1 refused
    }

    #[test]
    fn der_reader_strict() {
        let seq = der_tlv(0x30, &[der_tlv(0x02, &[1]), der_tlv(0x04, b"ab")].concat());
        let node = der_parse(&seq).unwrap();
        let children = der_children(&seq, &node).unwrap();
        assert_eq!(children.len(), 2);
        assert_eq!(children[1].content(&seq), b"ab");
        // Trailing data, indefinite length, high-tag, non-minimal
        // length, truncated content.
        let mut trailing = seq.clone();
        trailing.push(0);
        assert!(der_parse(&trailing).is_err());
        assert!(der_parse(&[0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]).is_err());
        assert!(der_parse(&[0x1f, 0x01, 0x00]).is_err());
        assert!(der_parse(&[0x04, 0x81, 0x02, 0x61, 0x62]).is_err());
        assert!(der_parse(&[0x04, 0x82, 0x00, 0x80]).is_err());
        assert!(der_parse(&[0x04, 0x05, 0x61]).is_err());
        // Long-form minimal length round-trips.
        let big = der_tlv(0x04, &vec![7u8; 300]);
        assert_eq!(der_parse(&big).unwrap().len, 300);
        // SET sorting is octet-string order.
        let sorted = der_sort_set(&[vec![0x31, 0x02], vec![0x30, 0x05], vec![0x30]]);
        assert_eq!(sorted, vec![vec![0x30], vec![0x30, 0x05], vec![0x31, 0x02]]);
    }

    #[test]
    fn hybrid_signer_policy_no_downgrade() {
        let ed = PadesSignerShape {
            algorithm: PadesSignerAlgorithm::Ed25519,
            spki_sha256_hex: "aa",
            signature_timestamp_verified: true,
        };
        let pq = PadesSignerShape {
            algorithm: PadesSignerAlgorithm::MlDsa65,
            spki_sha256_hex: "bb",
            signature_timestamp_verified: true,
        };
        assert!(validate_hybrid_signers(&[ed, pq], &["aa", "bb"]).is_ok());
        // Classical-only legacy form: refused.
        assert!(validate_hybrid_signers(&[ed], &["aa"]).is_err());
        assert!(validate_hybrid_signers(&[ed, ed], &["aa"]).is_err());
        // Unstamped or unpinned: refused.
        let unstamped = PadesSignerShape {
            signature_timestamp_verified: false,
            ..pq
        };
        assert!(validate_hybrid_signers(&[ed, unstamped], &["aa", "bb"]).is_err());
        assert!(validate_hybrid_signers(&[ed, pq], &["aa"]).is_err());
        assert!(byte_range_digest_ok(
            HashAlgorithm::Sha256,
            b"pdf-bytes",
            &HashAlgorithm::Sha256.digest(b"pdf-bytes")
        )
        .unwrap());
        assert_eq!(
            byte_range_digest_ok(HashAlgorithm::Sha256, b"pdf-bytes", &[0u8; 31]).unwrap_err(),
            EvidenceError::BadImprint
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(5)]
    fn der_read_never_overruns() {
        let bytes: [u8; 4] = kani::any();
        if let Ok(node) = der_read(&bytes, 0) {
            assert!(node.total_len() <= bytes.len());
            assert!(node.header_len >= 2);
        }
    }

    #[kani::proof]
    fn hash_lengths_and_oids_roundtrip() {
        for alg in [
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha512,
        ] {
            assert_eq!(HashAlgorithm::from_oid(alg.oid()), Some(alg));
        }
        // Imprint length gate is exact.
        for len in [31usize, 33] {
            let digest = alloc::vec![0u8; len];
            let ok = byte_range_digest_ok(HashAlgorithm::Sha256, b"x", &digest);
            assert!(ok.is_err());
        }
    }
}
