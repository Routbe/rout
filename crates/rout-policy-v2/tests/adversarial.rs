//! Adversarial tests: compromised web+DB+network. ROUT / Delplanche.
mod common;
use common::*;
use rout_policy_v2::policy::*;

fn signed(policy: &Policy, keys: &TestKeys) -> Vec<u8> {
    sign_both(keys, &policy.encode_canonical().unwrap())
}

#[test]
fn hybrid_accept_and_idempotent() {
    let keys = test_keys();
    let v = verifier(&keys);
    let mut store = MonotoneStore::new();
    let s = signed(&base_policy(), &keys);
    let acc = store.accept_signed(&s, &v, NOW, &[]).unwrap();
    assert_eq!(acc.policy_epoch, 1);
    assert_eq!(acc.subject(), b"jona");
    // Exact re-delivery idempotent.
    assert!(store.accept_signed(&s, &v, NOW, &[]).is_ok());
    assert_eq!(store.accepted_epoch(), Some(1));
}

#[test]
fn exactly_one_valid_signature_always_rejected() {
    // AND semantics: Ed25519-only-valid and ML-DSA-only-valid both fail.
    let keys = test_keys();
    let atk = attacker_keys();
    let v = verifier(&keys);
    let canonical = base_policy().encode_canonical().unwrap();
    // Attacker ML-DSA, genuine Ed25519.
    let mut mixed = sign_both(&atk, &canonical);
    let genuine = sign_both(&keys, &canonical);
    mixed[canonical.len()..canonical.len() + 64]
        .copy_from_slice(&genuine[canonical.len()..canonical.len() + 64]);
    let mut store = MonotoneStore::new();
    assert_eq!(
        store.accept_signed(&mixed, &v, NOW, &[]),
        Err(PolicyError::BadHybridSignature)
    );
    assert_eq!(store.accepted_epoch(), None);
    // Genuine ML-DSA, attacker Ed25519.
    let mut mixed2 = genuine.clone();
    let atk_signed = sign_both(&atk, &canonical);
    mixed2[canonical.len()..canonical.len() + 64]
        .copy_from_slice(&atk_signed[canonical.len()..canonical.len() + 64]);
    assert_eq!(
        store.accept_signed(&mixed2, &v, NOW, &[]),
        Err(PolicyError::BadHybridSignature)
    );
    // Stripped ML-DSA slot (downgrade to V1-style single sig): unparseable
    // as a signed object because slots are fixed-size.
    let stripped = &genuine[..canonical.len() + 64];
    assert!(store.accept_signed(stripped, &v, NOW, &[]).is_err());
    assert_eq!(store.accepted_epoch(), None);
}

#[test]
fn silent_bcc_and_pgp_swap_rejected_db_ignored() {
    let keys = test_keys();
    let atk = attacker_keys();
    let v = verifier(&keys);
    let mut store = MonotoneStore::new();
    let acc = store
        .accept_signed(&signed(&base_policy(), &keys), &v, NOW, &[])
        .unwrap();
    // DB proposes BCC/PGP: ignored, signed policy wins.
    assert_eq!(effective_bcc(&acc, Some("evil@example.com")), None);
    assert_eq!(
        effective_pgp_fingerprint(&acc, Some([0xEE; 32])),
        Some([0xAB; 32])
    );
    // Attacker-signed higher-epoch BCC injection + PGP swap.
    let mut evil = base_policy();
    evil.policy_epoch = 2;
    evil.mail_bcc = "evil@example.com".to_string();
    evil.pgp_fingerprint = Some([0xEE; 32]);
    evil.prev_anchor_hash = acc.anchor_hash;
    assert_eq!(
        store.accept_signed(&signed(&evil, &atk), &v, NOW, &[]),
        Err(PolicyError::BadHybridSignature)
    );
    assert_eq!(store.accepted_epoch(), Some(1));
}

#[test]
fn rollback_equal_epoch_conflict_and_fork_rejected() {
    let keys = test_keys();
    let v = verifier(&keys);
    let mut store = MonotoneStore::new();
    let acc1 = store
        .accept_signed(&signed(&base_policy(), &keys), &v, NOW, &[])
        .unwrap();
    let mut p2 = base_policy();
    p2.policy_epoch = 2;
    p2.prev_anchor_hash = acc1.anchor_hash;
    let acc2 = store
        .accept_signed(&signed(&p2, &keys), &v, NOW, &[])
        .unwrap();
    // Rollback to epoch 1 (genuine signatures, correct old chain).
    assert!(matches!(
        store.accept_signed(&signed(&base_policy(), &keys), &v, NOW, &[]),
        Err(PolicyError::Rollback { .. })
    ));
    // Equal epoch, different content.
    let mut conflict = p2.clone();
    conflict.mail_bcc = "other@example.com".to_string();
    assert!(matches!(
        store.accept_signed(&signed(&conflict, &keys), &v, NOW, &[]),
        Err(PolicyError::Rollback { .. })
    ));
    // Forked chain head at higher epoch.
    let mut fork = base_policy();
    fork.policy_epoch = 3;
    fork.prev_anchor_hash = [0xFF; 32];
    assert_eq!(
        store.accept_signed(&signed(&fork, &keys), &v, NOW, &[]),
        Err(PolicyError::ChainMismatch)
    );
    assert_eq!(store.accepted_epoch(), Some(2));
    assert_eq!(store.head(), acc2.anchor_hash);
}

#[test]
fn checkpoint_shrink_equivocation_and_unproven_growth_rejected() {
    let keys = test_keys();
    let v = verifier(&keys);
    let mut store = MonotoneStore::new();
    let acc1 = store
        .accept_signed(&signed(&base_policy(), &keys), &v, NOW, &[])
        .unwrap();
    // Shrink tree 4 -> 3.
    let mut p = base_policy();
    p.policy_epoch = 2;
    p.prev_anchor_hash = acc1.anchor_hash;
    p.log_tree_size = 3;
    assert_eq!(
        store.accept_signed(&signed(&p, &keys), &v, NOW, &[]),
        Err(PolicyError::CheckpointRollback)
    );
    // Same size, different root = equivocation.
    p.log_tree_size = 4;
    p.checkpoint_root = [0x99; 32];
    assert_eq!(
        store.accept_signed(&signed(&p, &keys), &v, NOW, &[]),
        Err(PolicyError::CheckpointRollback)
    );
    // Growth without consistency proof.
    p.log_tree_size = 8;
    assert_eq!(
        store.accept_signed(&signed(&p, &keys), &v, NOW, &[]),
        Err(PolicyError::CheckpointProofInvalid)
    );
    assert_eq!(store.accepted_epoch(), Some(1));
}

#[test]
fn native_only_lock_and_tamper_sweep() {
    let keys = test_keys();
    let v = verifier(&keys);
    let mut store = MonotoneStore::new();
    let s = signed(&base_policy(), &keys);
    let acc = store.accept_signed(&s, &v, NOW, &[]).unwrap();
    assert_eq!(
        authorize_client(&acc, ClientKind::Web),
        Err(PolicyError::NativeOnlyLock)
    );
    assert!(authorize_client(&acc, ClientKind::Native).is_ok());
    // Flip every canonical byte (sampled stride 1 over header+fields,
    // signatures untouched): never accepted by a fresh store.
    let canonical_len = s.len() - HYBRID_SIG_LEN;
    let mut rejected = 0usize;
    for i in 0..canonical_len {
        let mut m = s.clone();
        m[i] ^= 0x01;
        let mut fresh = MonotoneStore::new();
        assert!(fresh.accept_signed(&m, &v, NOW, &[]).is_err(), "byte {i}");
        rejected += 1;
    }
    assert_eq!(rejected, canonical_len);
    // Truncation at several lengths + trailing byte.
    for cut in [0, 8, 64, canonical_len, s.len() - 1] {
        let mut fresh = MonotoneStore::new();
        assert!(fresh.accept_signed(&s[..cut], &v, NOW, &[]).is_err());
    }
    let mut trailing = s.clone();
    trailing.push(0);
    let mut fresh = MonotoneStore::new();
    assert!(fresh.accept_signed(&trailing, &v, NOW, &[]).is_err());
}

#[test]
fn v1_object_and_alg_downgrade_rejected_at_parse() {
    let canonical = base_policy().encode_canonical().unwrap();
    let mut v1 = canonical.clone();
    v1[..8].copy_from_slice(b"ROUTPOL1");
    assert_eq!(parse_canonical(&v1), Err(PolicyError::BadMagic));
    for pair in [[0x01, 0x00], [0x00, 0x02], [0x02, 0x01], [0x01, 0x01]] {
        let mut d = canonical.clone();
        d[10] = pair[0];
        d[11] = pair[1];
        assert_eq!(parse_canonical(&d), Err(PolicyError::AlgDowngrade(pair)));
    }
    // Reserved flag.
    let mut r = canonical.clone();
    r[9] |= 0x40;
    assert!(matches!(
        parse_canonical(&r),
        Err(PolicyError::ReservedFlags(_))
    ));
}

#[test]
fn deterministic_mutation_fuzz_no_panic_no_accept() {
    // xorshift64*, fixed seed: 20k parser runs + 300 accept-path runs.
    let keys = test_keys();
    let v = verifier(&keys);
    let s = signed(&base_policy(), &keys);
    let mut state = 0x9E3779B97F4A7C15u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545F4914F6CDD1D)
    };
    for _ in 0..20_000 {
        let len = (next() % 512) as usize;
        let buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let _ = parse_canonical(&buf);
        let _ = rout_policy_v2::cose::parse_cose_key(&buf);
        let _ = rout_policy_v2::checkpoint::parse_c2sp_checkpoint(&buf);
    }
    for _ in 0..300 {
        let mut m = s.clone();
        let idx = (next() as usize) % m.len();
        m[idx] ^= 1 << (next() % 8);
        let mut fresh = MonotoneStore::new();
        assert!(fresh.accept_signed(&m, &v, NOW, &[]).is_err());
    }
}
