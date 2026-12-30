//! Shared hybrid signing helpers for tests. ROUT / Delplanche.
#![allow(dead_code)]
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use ml_dsa::{Keypair as _, MlDsa65, Seed, SigningKey as MlSigningKey};
use rout_policy_v2::policy::{HybridKeys, Policy};

pub const NOW: u64 = 1_700_000_100;

pub struct TestKeys {
    pub ed: EdSigningKey,
    pub ml: MlSigningKey<MlDsa65>,
}

pub fn test_keys() -> TestKeys {
    let ed = EdSigningKey::from_bytes(&[7u8; 32]);
    let seed = Seed::try_from([11u8; 32].as_slice()).unwrap();
    let ml = MlSigningKey::<MlDsa65>::from_seed(&seed);
    TestKeys { ed, ml }
}

pub fn attacker_keys() -> TestKeys {
    let ed = EdSigningKey::from_bytes(&[99u8; 32]);
    let seed = Seed::try_from([55u8; 32].as_slice()).unwrap();
    let ml = MlSigningKey::<MlDsa65>::from_seed(&seed);
    TestKeys { ed, ml }
}

pub fn verifier(keys: &TestKeys) -> HybridKeys {
    HybridKeys {
        ed25519: keys.ed.verifying_key(),
        ml_dsa65: keys.ml.verifying_key(),
    }
}

/// Sign canonical with both keys (Ed25519 domain-separated, ML-DSA ctx).
pub fn sign_both(keys: &TestKeys, canonical: &[u8]) -> Vec<u8> {
    let mut msg = b"ROUT-POLICY-V2\0".to_vec();
    msg.extend_from_slice(canonical);
    let ed_sig = keys.ed.sign(&msg);
    let ml_sig = keys
        .ml
        .expanded_key()
        .sign_deterministic(canonical, b"ROUT-POLICY-V2")
        .unwrap();
    let mut out = canonical.to_vec();
    out.extend_from_slice(&ed_sig.to_bytes());
    out.extend_from_slice(ml_sig.encode().as_slice());
    out
}

pub fn base_policy() -> Policy {
    Policy {
        native_only_lock: true,
        policy_epoch: 1,
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        subject: "jona".to_string(),
        mail_bcc: String::new(),
        pgp_fingerprint: Some([0xAB; 32]),
        prev_anchor_hash: [0u8; 32],
        log_tree_size: 4,
        checkpoint_root: [0x42; 32],
        webauthn_cose: None,
        signer_key_id: [1u8; 16],
    }
}
