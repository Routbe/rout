//! Invariant fuzz: RVE1 header parser, strict DER reader, ERS
//! reduced-tree walk. Arbitrary input must never panic; a parsed
//! header must round-trip its kind/holder codes, a parsed DER node
//! must fit its input, and a tree walk that succeeds must land on
//! a hash of the algorithm's length.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::envelope::{parse_header, EnvelopeKind, KeyHolder, ENVELOPE_MIN_BYTES};
use rout_crypto_core::pades_ers::{
    der_children, der_parse, reduced_hash_tree_root, HashAlgorithm,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = parse_header(data) {
        assert!(data.len() >= ENVELOPE_MIN_BYTES);
        assert_eq!(EnvelopeKind::from_code(header.kind.code()), Some(header.kind));
        assert_eq!(KeyHolder::from_code(header.holder.code()), Some(header.holder));
        assert_eq!(&data[..4], b"RVE1");
    }
    if let Ok(node) = der_parse(data) {
        assert_eq!(node.total_len(), data.len());
        if node.tag & 0x20 != 0 {
            if let Ok(children) = der_children(data, &node) {
                let tiled: usize = children.iter().map(|c| c.total_len()).sum();
                assert_eq!(tiled, node.len);
            }
        }
    }
    // ERS walk over attacker-shaped partial lists derived from the
    // input: split into 32-byte hashes, first is the leaf.
    if data.len() >= 64 {
        let hashes: Vec<Vec<u8>> = data.chunks(32).take(8).map(|c| c.to_vec()).collect();
        if hashes.iter().all(|h| h.len() == 32) {
            let partials = vec![hashes[1..].to_vec()];
            if let Ok(root) =
                reduced_hash_tree_root(HashAlgorithm::Sha256, &hashes[0], &partials)
            {
                assert_eq!(root.len(), 32);
            }
        }
    }
});
