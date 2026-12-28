//! Consistency + C2SP checkpoint/quorum tests.
//!
//! Vectors were generated independently of this crate with OpenSSL
//! Ed25519 signing over the C2SP signed-note / cosignature-v1
//! messages (test-only keys, seeds are SHA-256 of a labelled
//! test string; no production or hardware key is involved) and a
//! Python hashlib RFC 6962 tree over leaves "rout-leaf-0".. .
//! The raw Ed25519 check is anchored on the official RFC 8032
//! TEST 2 vector. Consistency is additionally checked exhaustively
//! for every 1 <= m < n <= 32 against a tree/proof builder written
//! directly from RFC 6962 SUBPROOF in this test file.

use rout_core::encoding::hex_decode;
use rout_core::inclusion::{
    expected_consistency_len, key_id, leaf_hash, node_hash, parse_checkpoint, verify_checkpoint,
    verify_consistency, verify_ed25519_strict, verify_transition, Error, QuorumPolicy, VerifierKey,
};

fn h(hex: &str) -> [u8; 32] {
    hex_decode(hex).unwrap().try_into().unwrap()
}

const LOG_KEY: VerifierKey = VerifierKey {
    name: "rout.be/log",
    public_key: h_const("e50cdef5ad94ac2a4a9bda2cedb4db5a2f888ccbe3223396639d9f15cf3251f4"),
};
const WITNESSES: [VerifierKey; 3] = [
    VerifierKey {
        name: "w1.example/witness",
        public_key: h_const("e81f95257d386c9c6a3ecca7de48a862466b706551e6dd3f7de2abf46d988d06"),
    },
    VerifierKey {
        name: "w2.example/witness",
        public_key: h_const("37045e77a707fe09a0ed561a512f1285a17ecf5b2b6d72b9d1d0963cf3d82461"),
    },
    VerifierKey {
        name: "w3.example/witness",
        public_key: h_const("7fdd62c2e99fb8d949992a55f2572f8ef59c415ae03391fad45cfbca4ec9a550"),
    },
];
const fn h_const(hex: &str) -> [u8; 32] {
    let b = hex.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = nib(b[2 * i]);
        let lo = nib(b[2 * i + 1]);
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    out
}
const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}
// Cosignatures in the vectors carry timestamp 1767000000.
const POLICY: QuorumPolicy = QuorumPolicy {
    quorum: 2,
    now_unix: 1_767_000_600,
    max_cosignature_age_secs: Some(3600),
    max_future_skew_secs: 300,
};
const CP5: &str = r#"rout.be/log
5
yMaWtam4iNLuMmDlooKtRSsvP+Qr3HP9ny40Qp2h7e4=

— rout.be/log zawXyXC2ao40jbQnjXFjH93kko/GRgVYhif3kbN10PBIcamLxlzLSmxY4aw7PBhPLzEqncyWA34a4ItozwzJLnR4mQI=
— w1.example/witness eHLcywAAAABpUkfA5qvK40R9ELjPMDQxuT5IY6MjZkbb/x41zNu21trsZEpxQW4uywIpZSaglAsawNQz/q/5YEMzoYHClqSgPRxWCw==
— w2.example/witness 1dSQwgAAAABpUkfABklSmGan34fEhAkqzeMEAijh+bZQEL6N+Xj27ysymrgcqmZZJEeK/uE5BiL3s8XylJujW8mxZvS7F6m3KaMyDw==
"#;
const CP5_ONE_WITNESS: &str = r#"rout.be/log
5
yMaWtam4iNLuMmDlooKtRSsvP+Qr3HP9ny40Qp2h7e4=

— rout.be/log zawXyXC2ao40jbQnjXFjH93kko/GRgVYhif3kbN10PBIcamLxlzLSmxY4aw7PBhPLzEqncyWA34a4ItozwzJLnR4mQI=
— w1.example/witness eHLcywAAAABpUkfA5qvK40R9ELjPMDQxuT5IY6MjZkbb/x41zNu21trsZEpxQW4uywIpZSaglAsawNQz/q/5YEMzoYHClqSgPRxWCw==
"#;
const CP5_NO_LOG: &str = r#"rout.be/log
5
yMaWtam4iNLuMmDlooKtRSsvP+Qr3HP9ny40Qp2h7e4=

— w1.example/witness eHLcywAAAABpUkfA5qvK40R9ELjPMDQxuT5IY6MjZkbb/x41zNu21trsZEpxQW4uywIpZSaglAsawNQz/q/5YEMzoYHClqSgPRxWCw==
— w2.example/witness 1dSQwgAAAABpUkfABklSmGan34fEhAkqzeMEAijh+bZQEL6N+Xj27ysymrgcqmZZJEeK/uE5BiL3s8XylJujW8mxZvS7F6m3KaMyDw==
"#;
const CP8: &str = r#"rout.be/log
8
/UNVEAIuqs7MnpDvMjo0tqFQu4xcNFzkhFEUS31GOXo=

— rout.be/log zawXyU46fhm8iLx1QBQNYnkraH+nQDzy3Qb5AgHJibxpyQTlyaTOIa3OaoSeajbTLyXroJGzcLwgkJSbE2xLtOdEUwY=
— w1.example/witness eHLcywAAAABpUkfANLR8gzJdkcecmlcFixilrqkXaegCFHGk9MYHgU4XW0+X+PXxZUIgCYyQ5OXn1qYPRrHnoochPcZHSS0/WUe6BQ==
— w2.example/witness 1dSQwgAAAABpUkfA1aPWfgAImCHul5nExA30zl/1TnA4hHgt9/tF4cIjNK9uBlM4/EVsHPZauZt7l1VFK8GpB0X6o3I0zIYSkmk4Bw==
— w3.example/witness kJkPpgAAAABpUkfALDCb++MXAWPYj48GQtUMR3I53AKPTvUG74F52ksybrdOZJh5TvLxWkx1nPxwolKggNjXnreVUUBJPL7HnYDoAg==
"#;
const CP5_SPLIT: &str = r#"rout.be/log
5
GJzM7YpNDmjzGSHVSWeIE4+NFQqHf5UqFfeSOQTi7r8=

— rout.be/log zawXyThslq7Ltwo1T9hyhln3gWEAy3nDLjURL+w5imLX82V1kjsplvjR8ByI22yQi4ymufmTea6hrcOgPFaXwxps0g8=
— w1.example/witness eHLcywAAAABpUkfAdPRU/Lv3aEQzHVb6zHV19gcQfx7HD2qFlUE3lA3AKG5ZsFn17g35qtQD4v1jzK7iT2i0twvOf8So6o+rZ6ufCg==
— w2.example/witness 1dSQwgAAAABpUkfADEVECOO8Ank2eErnIGK65xBFlInb7rZv3Fgkvh4ZupXf5QY9GIifxqIDU6bRFNOKewRgxzkO9GGJphQ2p2TRAg==
"#;
const CP3: &str = r#"rout.be/log
3
WrbJBnzrbNLjxzvhMp93/TkwhY4xZ3Dlt7dK91z7kQI=

— rout.be/log zawXycstOywHUGzwwTKx7pLiubUHggBAjLeUE7QjTZvHoMFiPPQ3iClJQ5JNkNNXNDrFse0Flhoo8YS7LJBXa4arHg8=
— w1.example/witness eHLcywAAAABpUkfAEZavT/WRj3oUB7WqvT4kPMmQ2zw1xvatK/LY24w2XLaCOjVFhCJ66yaG0WYkGwDsI+veVOXK9xyihZjUoPFcDQ==
— w2.example/witness 1dSQwgAAAABpUkfAgaMUwriVqNvW72bSSG3w7fSBaZ8rp3Btk0cBM/g3F3zGu/8kPwzpVujCY67+f06JHDG8lV4TlH2Qa7jHglWqBQ==
"#;
const CP5_EXT: &str = r#"rout.be/log
5
yMaWtam4iNLuMmDlooKtRSsvP+Qr3HP9ny40Qp2h7e4=
rout-extension v1

— rout.be/log zawXyUHPg4/2EdTrIGbITBcc3u/8SLljgpupVjKxQ0EuF2qsoSC1jOdj/rRlHzoCc7W88RKJSs/9GNUxlAOe1uu1OQs=
— w1.example/witness eHLcywAAAABpUkfAhWGYXbxNXpM2cZah1Tac4a/CwZFYfC7rJEkYltM0GwWs0dRxLyJBOTcHJIscBMQL+YCPXLIrMBcf5Ths+w7BDQ==
— w2.example/witness 1dSQwgAAAABpUkfAr1pSPZpXRhO5gR2Bkyso86e4AgC9LchFbPAbyuRYB1xLBlUwz838B3E+qajyVizRTQrh0LjJPY8E35oEPpeXCg==
"#;
const CP5_EVIL_WITNESS: &str = r#"rout.be/log
5
yMaWtam4iNLuMmDlooKtRSsvP+Qr3HP9ny40Qp2h7e4=

— rout.be/log zawXyXC2ao40jbQnjXFjH93kko/GRgVYhif3kbN10PBIcamLxlzLSmxY4aw7PBhPLzEqncyWA34a4ItozwzJLnR4mQI=
— w1.example/witness qDYExwAAAABpUkfAY9O3ODWc2LHeHKMhLh5SWcD+qmCKJMnBS+n/p3cAMyqdFtCrPHUcyjj35lq7dEdVtfjWz5kbt7C/1v0RugreCw==
— w2.example/witness 1dSQwgAAAABpUkfABklSmGan34fEhAkqzeMEAijh+bZQEL6N+Xj27ysymrgcqmZZJEeK/uE5BiL3s8XylJujW8mxZvS7F6m3KaMyDw==
"#;
const ROOT5: &str = "c8c696b5a9b888d2ee3260e5a282ad452b2f3fe42bdc73fd9f2e34429da1edee";
const ROOT8: &str = "fd435510022eaacecc9e90ef323a34b6a150bb8c5c345ce48451144b7d46397a";

#[test]
fn rfc8032_official_vector() {
    // RFC 8032 section 7.1 TEST 2: message 0x72.
    let pk = h("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let sig: [u8; 64] = hex_decode(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert_eq!(verify_ed25519_strict(&pk, &[0x72], &sig), Ok(()));
    assert!(verify_ed25519_strict(&pk, &[0x73], &sig).is_err());
    let mut bad = sig;
    bad[63] ^= 1;
    assert!(verify_ed25519_strict(&pk, &[0x72], &bad).is_err());
    // Small-order public key (identity encoding) is refused.
    assert_eq!(
        verify_ed25519_strict(&[0u8; 32], &[0x72], &sig),
        Err(Error::InvalidInput)
    );
}

#[test]
fn checkpoint_quorum_two_of_three() {
    let cp = verify_checkpoint(CP5, &LOG_KEY, &WITNESSES, &POLICY).unwrap();
    assert_eq!(cp.origin, "rout.be/log");
    assert_eq!(cp.tree_size, 5);
    assert_eq!(cp.root_hash, h(ROOT5));
    assert_eq!(cp.witnesses, ["w1.example/witness", "w2.example/witness"]);
    assert_eq!(cp.cosignature_times, [1_767_000_000, 1_767_000_000]);
    // Extension lines are signed and cosigned, not ignored.
    let ext = verify_checkpoint(CP5_EXT, &LOG_KEY, &WITNESSES, &POLICY).unwrap();
    assert_eq!(ext.tree_size, 5);
    let parsed = parse_checkpoint(CP5_EXT).unwrap();
    assert_eq!(parsed.extensions, ["rout-extension v1"]);
    // Quorum 3 of 3 on CP8 (all three cosigned).
    let p3 = QuorumPolicy {
        quorum: 3,
        ..POLICY
    };
    assert_eq!(
        verify_checkpoint(CP8, &LOG_KEY, &WITNESSES, &p3)
            .unwrap()
            .witnesses
            .len(),
        3
    );
    assert_eq!(
        verify_checkpoint(CP5, &LOG_KEY, &WITNESSES, &p3),
        Err(Error::QuorumNotMet { have: 2, need: 3 })
    );
}

#[test]
fn checkpoint_negatives() {
    // One witness only: quorum not met.
    assert_eq!(
        verify_checkpoint(CP5_ONE_WITNESS, &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::QuorumNotMet { have: 1, need: 2 })
    );
    // Witnesses without the log signature: never trusted.
    assert_eq!(
        verify_checkpoint(CP5_NO_LOG, &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::LogSignatureInvalid)
    );
    // A line claiming w1's name under an attacker's key: hard fail
    // even though w2 plus the forged line would reach quorum 2.
    assert_eq!(
        verify_checkpoint(CP5_EVIL_WITNESS, &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::WitnessSignatureInvalid)
    );
    // Tampered body (size 5 -> 6) breaks every signature.
    let tampered = CP5.replacen("\n5\n", "\n6\n", 1);
    assert_eq!(
        verify_checkpoint(&tampered, &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::LogSignatureInvalid)
    );
    // Wrong configured log key.
    let wrong_log = VerifierKey {
        public_key: WITNESSES[0].public_key,
        ..LOG_KEY
    };
    assert_eq!(
        verify_checkpoint(CP5, &wrong_log, &WITNESSES, &POLICY),
        Err(Error::LogSignatureInvalid)
    );
    // Stale cosignatures under a freshness policy; future ones too.
    let stale = QuorumPolicy {
        now_unix: 1_767_000_000 + 7200,
        ..POLICY
    };
    assert_eq!(
        verify_checkpoint(CP5, &LOG_KEY, &WITNESSES, &stale),
        Err(Error::WitnessSignatureInvalid)
    );
    let future = QuorumPolicy {
        now_unix: 1_767_000_000 - 7200,
        ..POLICY
    };
    assert_eq!(
        verify_checkpoint(CP5, &LOG_KEY, &WITNESSES, &future),
        Err(Error::WitnessSignatureInvalid)
    );
    // Policy abuse: quorum 0, quorum above witness count, dupes.
    for bad in [
        QuorumPolicy {
            quorum: 0,
            ..POLICY
        },
        QuorumPolicy {
            quorum: 4,
            ..POLICY
        },
    ] {
        assert_eq!(
            verify_checkpoint(CP5, &LOG_KEY, &WITNESSES, &bad),
            Err(Error::InvalidPolicy)
        );
    }
    let dupes = [WITNESSES[0], WITNESSES[0]];
    assert_eq!(
        verify_checkpoint(CP5, &LOG_KEY, &dupes, &POLICY),
        Err(Error::InvalidPolicy)
    );
    // Key IDs are type-separated: log 0x01 vs cosignature 0x04.
    assert_ne!(
        key_id("w1.example/witness", 0x01, &WITNESSES[0].public_key),
        key_id("w1.example/witness", 0x04, &WITNESSES[0].public_key)
    );
}

#[test]
fn transition_split_view_and_rollback() {
    let cp5 = verify_checkpoint(CP5, &LOG_KEY, &WITNESSES, &POLICY).unwrap();
    let proof: Vec<[u8; 32]> = vec![
        h("47eef7c618068f04c5a290c00ab8cc1b837108d593092379d69982ea13da34f3"),
        h("6a855d6ec2667148af979731268456e89f101de266f2505bd5831577d77f0e2f"),
        h("2500f4b65ccd9d15a9649e580abe1027203d8d0d15e7d73d970c4bbdbf9cc256"),
        h("0bbeee7dd3f11be93b26af3b7770977fc6f24ce9dda18873513b175923bab389"),
    ];
    let cp8 = verify_transition(&cp5, CP8, &proof, &LOG_KEY, &WITNESSES, &POLICY).unwrap();
    assert_eq!(cp8.tree_size, 8);
    assert_eq!(cp8.root_hash, h(ROOT8));
    // Identical checkpoint, empty proof: ok.
    assert!(verify_transition(&cp5, CP5, &[], &LOG_KEY, &WITNESSES, &POLICY).is_ok());
    // Split view: same size, different root, fully signed +
    // quorum-cosigned, still refused.
    assert_eq!(
        verify_transition(&cp5, CP5_SPLIT, &[], &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::SplitView)
    );
    // Rollback: smaller signed checkpoint refused.
    assert_eq!(
        verify_transition(&cp5, CP3, &[], &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::Rollback)
    );
    // Forged consistency: one node flipped.
    let mut bad = proof.clone();
    bad[1][0] ^= 1;
    assert!(verify_transition(&cp5, CP8, &bad, &LOG_KEY, &WITNESSES, &POLICY).is_err());
    // Truncated / extended proof: exact length enforced.
    assert_eq!(
        verify_transition(&cp5, CP8, &proof[..3], &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::InvalidInput)
    );
    let mut ext = proof.clone();
    ext.push(h(ROOT5));
    assert_eq!(
        verify_transition(&cp5, CP8, &ext, &LOG_KEY, &WITNESSES, &POLICY),
        Err(Error::InvalidInput)
    );
}

// --- Exhaustive consistency vs an independent RFC 6962 builder ---

fn mth(leaves: &[Vec<u8>]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaf_hash(&leaves[0]);
    }
    let mut k = 1usize;
    while k * 2 < leaves.len() {
        k *= 2;
    }
    node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
}

fn subproof(m: usize, leaves: &[Vec<u8>], b: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        return if b { Vec::new() } else { vec![mth(leaves)] };
    }
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    if m <= k {
        let mut p = subproof(m, &leaves[..k], b);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = subproof(m - k, &leaves[k..], false);
        p.push(mth(&leaves[..k]));
        p
    }
}

#[test]
fn consistency_exhaustive_up_to_32() {
    let leaves: Vec<Vec<u8>> = (0..32)
        .map(|i| format!("rout-leaf-{i}").into_bytes())
        .collect();
    for n in 1..=32usize {
        for m in 1..=n {
            let proof = subproof(m, &leaves[..n], true);
            assert_eq!(
                expected_consistency_len(m as u64, n as u64),
                Some(proof.len()),
                "len {m}->{n}"
            );
            assert_eq!(
                verify_consistency(
                    m as u64,
                    &mth(&leaves[..m]),
                    n as u64,
                    &mth(&leaves[..n]),
                    &proof
                ),
                Ok(()),
                "verify {m}->{n}"
            );
            if !proof.is_empty() {
                let mut bad = proof.clone();
                bad[0][31] ^= 1;
                assert!(
                    verify_consistency(
                        m as u64,
                        &mth(&leaves[..m]),
                        n as u64,
                        &mth(&leaves[..n]),
                        &bad
                    )
                    .is_err(),
                    "tampered {m}->{n} must fail"
                );
            }
        }
    }
    // Bounds: empty old tree, rollback, same-size split view.
    let root = mth(&leaves[..5]);
    assert_eq!(
        verify_consistency(0, &root, 5, &root, &[]),
        Err(Error::InvalidInput)
    );
    assert_eq!(expected_consistency_len(0, 5), None);
    assert_eq!(expected_consistency_len(6, 5), None);
    assert_eq!(
        verify_consistency(6, &root, 5, &root, &[]),
        Err(Error::Rollback)
    );
    assert_eq!(
        verify_consistency(5, &root, 5, &mth(&leaves[..6]), &[]),
        Err(Error::SplitView)
    );
}
