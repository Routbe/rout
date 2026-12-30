use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlSigner};
use rout_ceremony_vss::feldman::deal;
use rout_ceremony_vss::root_policy::*;
use rout_ceremony_vss::transcript::*;

/// Fake custodian keys only, derived from fixed test seeds.
struct FakeCustodian {
    ed: SigningKey,
    ml_pk: Vec<u8>,
    ml_sk: ml_dsa_65::PrivateKey,
}
fn fake(seed: u8) -> FakeCustodian {
    let ed = SigningKey::from_bytes(&[seed; 32]);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed ^ 0x5a; 32]);
    FakeCustodian {
        ed,
        ml_pk: pk.into_bytes().to_vec(),
        ml_sk: sk,
    }
}
fn sign(t: &Transcript, x: u8, c: &FakeCustodian) -> HybridSignature {
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(&t.digest());
    HybridSignature {
        share_x: x,
        ed25519_sig: c.ed.sign(&msg).to_bytes(),
        mldsa_sig: c
            .ml_sk
            .try_sign_with_seed(&[0xA5; 32], &msg, MLDSA_CTX)
            .unwrap()
            .to_vec(),
    }
}
fn fixture() -> (Transcript, Vec<FakeCustodian>) {
    let seed = [0x11u8; 32];
    let rand = vec![0x22u8; 128];
    let (_shares, commitments) = deal(&seed, 2, 3, &rand).unwrap();
    let fakes: Vec<FakeCustodian> = (1..=3).map(fake).collect();
    let tags: [&[u8]; 3] = [b"tkey", b"nitrokey3", b"steel"];
    let custodians = fakes
        .iter()
        .enumerate()
        .map(|(i, c)| Custodian {
            vendor_tag: tags[i].to_vec(),
            share_x: i as u8 + 1,
            ed25519_pk: c.ed.verifying_key().to_bytes(),
            mldsa_pk: c.ml_pk.clone(),
        })
        .collect();
    (
        Transcript {
            ceremony_id: [0xC3; 16],
            k: 2,
            n: 3,
            commitments,
            custodians,
        },
        fakes,
    )
}

#[test]
fn hybrid_and_both_required() {
    let (t, fakes) = fixture();
    let sigs: Vec<HybridSignature> = fakes
        .iter()
        .enumerate()
        .map(|(i, c)| sign(&t, i as u8 + 1, c))
        .collect();
    for s in &sigs {
        verify_hybrid(&t, s).unwrap();
    }
    assert_eq!(count_valid_signers(&t, &sigs), 3);
    assert_eq!(count_valid_signers(&t, &sigs[..2]), 2);
    // Ed25519-only forgery: valid Ed, garbage ML-DSA -> reject (AND).
    let mut ed_only = sigs[0].clone();
    ed_only.mldsa_sig[0] ^= 1;
    assert_eq!(verify_hybrid(&t, &ed_only), Err(SigError::BadMlDsaSig));
    // ML-DSA-only forgery: garbage Ed, valid ML-DSA -> reject (AND).
    let mut ml_only = sigs[0].clone();
    ml_only.ed25519_sig[0] ^= 1;
    assert_eq!(verify_hybrid(&t, &ml_only), Err(SigError::BadEd25519Sig));
    // Wrong custodian attribution, duplicates count once, tampered
    // transcript (commitment flip) invalidates every signature.
    let mut wrong_x = sigs[0].clone();
    wrong_x.share_x = 2;
    assert!(verify_hybrid(&t, &wrong_x).is_err());
    assert_eq!(
        count_valid_signers(&t, &[sigs[0].clone(), sigs[0].clone()]),
        1
    );
    let mut t2 = t.clone();
    t2.commitments.limbs[0][0][0] ^= 1;
    assert_eq!(count_valid_signers(&t2, &sigs), 0);
    // Digest is deterministic and custodian order does not matter.
    let mut t3 = t.clone();
    t3.custodians.reverse();
    assert_eq!(t.digest(), t3.digest());
}

const DAY: i64 = 24 * 3600;
fn root(version: u64, revoked: Vec<Vec<u8>>) -> RootMetadata {
    let d = |role, ids: Vec<Vec<u8>>, threshold, days| RoleDelegation {
        role,
        key_ids: ids,
        threshold,
        not_before: 0,
        expires: days * DAY,
    };
    RootMetadata {
        version,
        not_before: 0,
        expires: 365 * DAY,
        delegations: vec![
            d(Role::Root, vec![vec![1], vec![2], vec![3]], 2, 365),
            d(Role::Targets, vec![vec![4]], 1, 120),
            d(Role::Snapshot, vec![vec![5]], 1, 120),
            d(Role::Timestamp, vec![vec![6]], 1, 14),
        ],
        revoked_key_ids: revoked,
    }
}

#[test]
fn root_policy_shape_windows_rotation_revocation() {
    let now = 10 * DAY;
    validate_root(&root(1, vec![]), now).unwrap();
    // Daily key window 90..=180d enforced both ways.
    let mut m = root(1, vec![]);
    m.delegations[1].expires = 89 * DAY;
    assert_eq!(validate_root(&m, now), Err(PolicyError::ValidityTooShort));
    m.delegations[1].expires = 181 * DAY;
    assert_eq!(validate_root(&m, now), Err(PolicyError::ValidityTooLong));
    m.delegations[1].expires = 180 * DAY;
    validate_root(&m, now).unwrap();
    // Timestamp > 30d, root shape, expiry, duplicate/revoked keys.
    let mut m = root(1, vec![]);
    m.delegations[3].expires = 31 * DAY;
    assert_eq!(validate_root(&m, now), Err(PolicyError::ValidityTooLong));
    let mut m = root(1, vec![]);
    m.delegations[0].threshold = 1;
    assert_eq!(validate_root(&m, now), Err(PolicyError::BadRootShape));
    assert_eq!(
        validate_root(&root(1, vec![]), 400 * DAY),
        Err(PolicyError::Expired)
    );
    let mut m = root(1, vec![]);
    m.delegations[1].key_ids = vec![vec![1]];
    assert_eq!(validate_root(&m, now), Err(PolicyError::DuplicateKey));
    assert_eq!(
        validate_root(&root(1, vec![vec![4]]), now),
        Err(PolicyError::RevokedKeyPresent)
    );
    // Rotation: threshold of old AND new, version+1, revocations monotone.
    let old = root(1, vec![vec![9]]);
    let new = root(2, vec![vec![9], vec![4]]);
    // new revokes daily key 4 but still delegates to it -> reject.
    assert_eq!(
        validate_rotation(&old, &new, 2, 2, now),
        Err(PolicyError::RevokedKeyPresent)
    );
    let mut new2 = root(2, vec![vec![9]]);
    new2.delegations[1].key_ids = vec![vec![7]]; // rotated daily key
    validate_rotation(&old, &new2, 2, 3, now).unwrap();
    assert_eq!(
        validate_rotation(&old, &new2, 1, 3, now),
        Err(PolicyError::InsufficientOldSignatures)
    );
    assert_eq!(
        validate_rotation(&old, &new2, 2, 1, now),
        Err(PolicyError::InsufficientNewSignatures)
    );
    assert_eq!(
        validate_rotation(&old, &root(3, vec![vec![9]]), 2, 2, now),
        Err(PolicyError::VersionNotMonotonic)
    );
    assert_eq!(
        validate_rotation(&old, &root(2, vec![]), 2, 2, now),
        Err(PolicyError::RevocationNotCarriedForward)
    );
}
