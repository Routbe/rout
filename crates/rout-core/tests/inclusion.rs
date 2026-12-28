//! Inclusion-proof tests against a tree computed independently
//! with Python hashlib (RFC 6962 leaf/node hashing), 5 leaves
//! "rout-leaf-0".."rout-leaf-4", proof for index 2.

use rout_core::encoding::{base64_encode, hex_decode};
use rout_core::inclusion::{
    expected_proof_len, leaf_hash, parse_checkpoint, verify_inclusion, Error,
};

fn h(hex: &str) -> [u8; 32] {
    hex_decode(hex).unwrap().try_into().unwrap()
}

const ROOT: &str = "c8c696b5a9b888d2ee3260e5a282ad452b2f3fe42bdc73fd9f2e34429da1edee";
const PROOF2: [&str; 3] = [
    "c4e50036bc6be26f793eec96a838f2f94c19f2731d9774d2c903f681522fc626",
    "d010e92d4d43dc7ae973a9b142fff08d5a837137b242f640ef9aa4a99606faef",
    "47eef7c618068f04c5a290c00ab8cc1b837108d593092379d69982ea13da34f3",
];

#[test]
fn valid_proof_and_single_leaf_tree() {
    let path: Vec<[u8; 32]> = PROOF2.iter().map(|s| h(s)).collect();
    assert_eq!(
        verify_inclusion(b"rout-leaf-2", 2, 5, &path, &h(ROOT)),
        Ok(())
    );
    assert_eq!(expected_proof_len(2, 5), Some(3));
    let root1 = h("ea57808ad1e6f38f923a599ddc1feb06864ec7df6c3093d64587c8ac9727f145");
    assert_eq!(leaf_hash(b"rout-leaf-0"), root1);
    assert_eq!(verify_inclusion(b"rout-leaf-0", 0, 1, &[], &root1), Ok(()));
}

#[test]
fn negatives_fail() {
    let path: Vec<[u8; 32]> = PROOF2.iter().map(|s| h(s)).collect();
    // Wrong leaf, wrong index, tampered path node, wrong root.
    assert_eq!(
        verify_inclusion(b"rout-leaf-3", 2, 5, &path, &h(ROOT)),
        Err(Error::ProofMismatch)
    );
    assert!(verify_inclusion(b"rout-leaf-2", 3, 5, &path, &h(ROOT)).is_err());
    let mut tampered = path.clone();
    tampered[0][0] ^= 1;
    assert_eq!(
        verify_inclusion(b"rout-leaf-2", 2, 5, &tampered, &h(ROOT)),
        Err(Error::ProofMismatch)
    );
    let mut bad_root = h(ROOT);
    bad_root[31] ^= 1;
    assert_eq!(
        verify_inclusion(b"rout-leaf-2", 2, 5, &path, &bad_root),
        Err(Error::ProofMismatch)
    );
    // Truncated / extended path, out-of-range index, empty tree.
    assert_eq!(
        verify_inclusion(b"rout-leaf-2", 2, 5, &path[..2], &h(ROOT)),
        Err(Error::InvalidInput)
    );
    let mut extended = path.clone();
    extended.push(h(ROOT));
    assert_eq!(
        verify_inclusion(b"rout-leaf-2", 2, 5, &extended, &h(ROOT)),
        Err(Error::InvalidInput)
    );
    assert_eq!(expected_proof_len(5, 5), None);
    assert_eq!(expected_proof_len(0, 0), None);
}

#[test]
fn checkpoint_parse_strict() {
    let text = format!(
        "rout.be/log\n5\n{}\n\n— rout.be/log AAAAAA==\n",
        base64_encode(&h(ROOT))
    );
    let cp = parse_checkpoint(&text).unwrap();
    assert_eq!(cp.origin, "rout.be/log");
    assert_eq!(cp.tree_size, 5);
    assert_eq!(cp.root_hash, h(ROOT));
    // Parsing alone trusts nothing: signature/quorum verification
    // lives in tests/tlog.rs and this unsigned fixture (a bare key ID is
    // not a signature) must not verify there.
    assert_eq!(cp.signatures.len(), 1);
    assert_eq!(
        cp.body,
        format!("rout.be/log\n5\n{}\n", base64_encode(&h(ROOT)))
    );
    // Malformed shapes refuse.
    for bad in [
        "rout.be/log\n0\nAAAA\n\n— x AAAA\n",
        "rout.be/log\n05\nAAAA\n\n— x AAAA\n",
        "rout.be/log\n5\nnot-base64!\n\n— x AAAA\n",
        "rout.be/log\n5\nAAAA\n",
        "bad origin\n5\nAAAA\n\n— x AAAA\n",
    ] {
        assert_eq!(
            parse_checkpoint(bad),
            Err(Error::MalformedCheckpoint),
            "{bad:?}"
        );
    }
}
