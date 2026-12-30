//! TUF gate tests (Taak 2): canonical Root, key_id binding,
//! chain walk v1->v2->v3, rotation
//! v1 [nitrokey-1, steel-a, steel-b] -> v2 [nitrokey-1, tkey,
//! steel-b] (nitrokey-2 never root), attacks: 1-of-3, replay of
//! revoked/old root, version skip, duplicate signature.
//! Fake keys only, fixed seeds.
use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlSigner};
use rout_ceremony_vss::tuf_root::*;

const NOW: i64 = 1_800_000_000;

struct Fake {
    tag: &'static [u8],
    ed: SigningKey,
    ml_pk: Vec<u8>,
    ml_sk: ml_dsa_65::PrivateKey,
}
fn fake(tag: &'static [u8], seed: u8) -> Fake {
    let ed = SigningKey::from_bytes(&[seed; 32]);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed ^ 0x5a; 32]);
    Fake {
        tag,
        ed,
        ml_pk: pk.into_bytes().to_vec(),
        ml_sk: sk,
    }
}
impl Fake {
    fn key(&self) -> RootKey {
        RootKey {
            tag: self.tag.to_vec(),
            ed25519_pk: self.ed.verifying_key().to_bytes(),
            mldsa_pk: self.ml_pk.clone(),
        }
    }
    fn sign(&self, root: &Root) -> RootSignature {
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(&root.digest().unwrap());
        RootSignature {
            key_id: self.key().key_id(),
            ed25519_sig: self.ed.sign(&msg).to_bytes(),
            mldsa_sig: self
                .ml_sk
                .try_sign_with_seed(&[0xA5; 32], &msg, MLDSA_CTX)
                .unwrap()
                .to_vec(),
        }
    }
}
fn root(version: u64, fakes: &[&Fake], revoked: Vec<KeyId>) -> Root {
    Root {
        version,
        not_before: NOW - 3600,
        expires: NOW + 180 * 24 * 3600,
        threshold: 2,
        keys: fakes.iter().map(|f| f.key()).collect(),
        revoked,
    }
}
struct Cast {
    nk1: Fake,
    steel_a: Fake,
    steel_b: Fake,
    tkey: Fake,
    nk2: Fake,
}
fn cast() -> Cast {
    Cast {
        nk1: fake(b"nitrokey-1", 1),
        steel_a: fake(b"steel-a", 2),
        steel_b: fake(b"steel-b", 3),
        tkey: fake(b"tkey", 4),
        nk2: fake(b"nitrokey-2", 5),
    }
}
/// v1 [nk1, steel-a, steel-b] signed nk1+steel-b;
/// v2 [nk1, tkey, steel-b] revoking steel-a, signed nk1+steel-b+tkey;
/// v3 same set as v2, signed tkey+steel-b.
fn chain(c: &Cast) -> (SignedRoot, SignedRoot, SignedRoot) {
    let v1r = root(1, &[&c.nk1, &c.steel_a, &c.steel_b], vec![]);
    let v1 = SignedRoot {
        signatures: vec![c.nk1.sign(&v1r), c.steel_b.sign(&v1r)],
        root: v1r,
    };
    let v2r = root(
        2,
        &[&c.nk1, &c.tkey, &c.steel_b],
        vec![c.steel_a.key().key_id()],
    );
    let v2 = SignedRoot {
        signatures: vec![c.nk1.sign(&v2r), c.steel_b.sign(&v2r), c.tkey.sign(&v2r)],
        root: v2r,
    };
    let v3r = root(
        3,
        &[&c.nk1, &c.tkey, &c.steel_b],
        vec![c.steel_a.key().key_id()],
    );
    let v3 = SignedRoot {
        signatures: vec![c.tkey.sign(&v3r), c.steel_b.sign(&v3r)],
        root: v3r,
    };
    (v1, v2, v3)
}

#[test]
fn canonical_deterministic_order_free_and_bound() {
    let c = cast();
    let a = root(1, &[&c.nk1, &c.steel_a, &c.steel_b], vec![]);
    let b = root(1, &[&c.steel_b, &c.nk1, &c.steel_a], vec![]);
    assert_eq!(a.canonical_bytes().unwrap(), b.canonical_bytes().unwrap());
    assert_eq!(a.digest().unwrap(), b.digest().unwrap());
    // Any field change changes the digest (version, tag, key half).
    let mut v = a.clone();
    v.version = 2;
    assert_ne!(a.digest().unwrap(), v.digest().unwrap());
    let mut t = a.clone();
    t.keys[0].tag = b"nitrokey-9".to_vec();
    assert_ne!(a.digest().unwrap(), t.digest().unwrap());
    // key_id binds BOTH halves: same Ed, other ML-DSA -> other id.
    let mut hybrid = c.nk1.key();
    let id0 = hybrid.key_id();
    hybrid.mldsa_pk = c.tkey.ml_pk.clone();
    assert_ne!(id0, hybrid.key_id());
    let mut hybrid2 = c.nk1.key();
    hybrid2.ed25519_pk = c.tkey.ed.verifying_key().to_bytes();
    assert_ne!(id0, hybrid2.key_id());
}

#[test]
fn rotation_v1_to_v2_and_chain_walk_v1_v2_v3() {
    let c = cast();
    let (v1, v2, v3) = chain(&c);
    let fin = walk_chain(&v1, &[v2.clone(), v3.clone()], NOW).unwrap();
    assert_eq!(fin.version, 3);
    assert_eq!(fin.key_ids(), v3.root.key_ids());
    // Signer pinning for rout-activate: exact final set passes,
    // the old v1 set (with revoked steel-a) refuses.
    let pinned = v3.root.key_ids();
    assert!(activate_gate(&v1, &[v2.clone(), v3.clone()], &pinned, NOW).is_ok());
    assert_eq!(
        activate_gate(&v1, &[v2, v3], &v1.root.key_ids(), NOW),
        Err(TufError::PinMismatch)
    );
}

#[test]
fn attack_1_of_3_refuses_both_sides() {
    let c = cast();
    let (v1, _v2, _v3) = chain(&c);
    // Genesis with only 1 signer.
    let mut weak = v1.clone();
    weak.signatures.truncate(1);
    assert_eq!(
        walk_chain(&weak, &[], NOW),
        Err(TufError::InsufficientNewSignatures)
    );
    // Rotation signed by only 1 old + 1 new (nk1 alone counts for
    // both, still 1 < 2 on each side).
    let v2r = root(
        2,
        &[&c.nk1, &c.tkey, &c.steel_b],
        vec![c.steel_a.key().key_id()],
    );
    let v2 = SignedRoot {
        signatures: vec![c.nk1.sign(&v2r)],
        root: v2r,
    };
    assert_eq!(
        walk_chain(&v1, &[v2], NOW),
        Err(TufError::InsufficientOldSignatures)
    );
    // 2 old but only 1 new: steel-a+steel-b sign, tkey/nk1 absent
    // -> new side has only steel-b.
    let v2r = root(
        2,
        &[&c.nk1, &c.tkey, &c.steel_b],
        vec![c.steel_a.key().key_id()],
    );
    let v2 = SignedRoot {
        signatures: vec![c.steel_a.sign(&v2r), c.steel_b.sign(&v2r)],
        root: v2r,
    };
    assert_eq!(
        walk_chain(&v1, &[v2], NOW),
        Err(TufError::InsufficientNewSignatures)
    );
}

#[test]
fn attack_duplicate_signature_same_key_id_hard_fail() {
    let c = cast();
    let (v1, v2, _v3) = chain(&c);
    // Same key_id twice must not reach threshold 2.
    let mut dup = v1.clone();
    dup.signatures = vec![dup.signatures[0].clone(), dup.signatures[0].clone()];
    assert_eq!(
        walk_chain(&dup, &[], NOW),
        Err(TufError::DuplicateSignature)
    );
    // Duplicate inside a rotation list also hard-fails, even with
    // enough distinct signers present.
    let mut dup2 = v2.clone();
    dup2.signatures.push(dup2.signatures[0].clone());
    assert_eq!(
        walk_chain(&v1, &[dup2], NOW),
        Err(TufError::DuplicateSignature)
    );
}

#[test]
fn attack_replay_revoked_and_old_root_refuses() {
    let c = cast();
    let (v1, v2, v3) = chain(&c);
    // Replay v1 after v2 (rollback to pre-revocation root).
    assert_eq!(
        walk_chain(&v1, &[v2.clone(), v1.clone()], NOW),
        Err(TufError::VersionReplay)
    );
    // Revoked steel-a tries to sign v3 back in / sign a v3 update.
    let v3r = root(
        3,
        &[&c.nk1, &c.tkey, &c.steel_b],
        vec![c.steel_a.key().key_id()],
    );
    let forged = SignedRoot {
        signatures: vec![c.steel_a.sign(&v3r), c.steel_b.sign(&v3r)],
        root: v3r,
    };
    assert_eq!(
        walk_chain(&v1, &[v2.clone(), forged], NOW),
        Err(TufError::RevokedSigner)
    );
    // Resurrection: v3 re-adds steel-a and drops the revocation.
    let v3r = root(3, &[&c.steel_a, &c.tkey, &c.steel_b], vec![]);
    let resurrect = SignedRoot {
        signatures: vec![
            c.tkey.sign(&v3r),
            c.steel_b.sign(&v3r),
            c.steel_a.sign(&v3r),
        ],
        root: v3r,
    };
    assert_eq!(
        walk_chain(&v1, &[v2.clone(), resurrect], NOW),
        Err(TufError::RevocationDropped)
    );
    // Revoked key present in set while revocation carried.
    let v3r = root(
        3,
        &[&c.steel_a, &c.tkey, &c.steel_b],
        vec![c.steel_a.key().key_id()],
    );
    let present = SignedRoot {
        signatures: vec![c.tkey.sign(&v3r), c.steel_b.sign(&v3r)],
        root: v3r,
    };
    assert_eq!(
        walk_chain(&v1, &[v2, present], NOW),
        Err(TufError::RevokedKeyPresent)
    );
    let _ = v3;
}

#[test]
fn attack_version_skip_refuses() {
    let c = cast();
    let (v1, _v2, v3) = chain(&c);
    // v1 -> v3 directly, however well signed.
    assert_eq!(walk_chain(&v1, &[v3], NOW), Err(TufError::VersionSkip));
}

#[test]
fn nitrokey2_never_root() {
    let c = cast();
    let (v1, _v2, _v3) = chain(&c);
    let v2r = root(
        2,
        &[&c.nk1, &c.nk2, &c.steel_b],
        vec![c.steel_a.key().key_id()],
    );
    let v2 = SignedRoot {
        signatures: vec![c.nk1.sign(&v2r), c.steel_b.sign(&v2r), c.nk2.sign(&v2r)],
        root: v2r,
    };
    assert_eq!(
        walk_chain(&v1, &[v2], NOW),
        Err(TufError::ForbiddenCustodian)
    );
}

#[test]
fn hybrid_and_and_unknown_signer_refuse() {
    let c = cast();
    let (v1, _v2, _v3) = chain(&c);
    // Ed-only forgery (ML-DSA half corrupted) refuses.
    let mut ed_only = v1.clone();
    ed_only.signatures[0].mldsa_sig[0] ^= 1;
    assert_eq!(walk_chain(&ed_only, &[], NOW), Err(TufError::BadSignature));
    // ML-DSA-only forgery (Ed half corrupted) refuses.
    let mut ml_only = v1.clone();
    ml_only.signatures[0].ed25519_sig[0] ^= 1;
    assert_eq!(walk_chain(&ml_only, &[], NOW), Err(TufError::BadSignature));
    // Unknown signer (tkey not in v1) present -> refuse, not ignore.
    let mut unknown = v1.clone();
    unknown.signatures.push(c.tkey.sign(&v1.root));
    assert_eq!(walk_chain(&unknown, &[], NOW), Err(TufError::UnknownSigner));
    // Signature bound to key_id: nk1 signature relabelled as
    // steel-b's key_id does not verify under steel-b's key.
    let mut relabel = v1.clone();
    relabel.signatures[0].key_id = c.steel_b.key().key_id();
    relabel.signatures.truncate(1);
    relabel.signatures.push(c.nk1.sign(&v1.root));
    assert_eq!(walk_chain(&relabel, &[], NOW), Err(TufError::BadSignature));
}

#[test]
fn expired_and_bad_shape_refuse() {
    let c = cast();
    let (v1, _v2, _v3) = chain(&c);
    assert_eq!(
        walk_chain(&v1, &[], NOW + 181 * 24 * 3600),
        Err(TufError::Expired)
    );
    let mut bad = v1.clone();
    bad.root.threshold = 1;
    assert_eq!(walk_chain(&bad, &[], NOW), Err(TufError::BadShape));
    let mut dupkey = v1.clone();
    dupkey.root.keys[1] = dupkey.root.keys[0].clone();
    assert!(walk_chain(&dupkey, &[], NOW).is_err());
}
