//! Adversarial tests: a compromised DB/web tier must not be able to inject
//! a BCC, change the PGP key, roll back the epoch, clear the Native-Only
//! Lock, or tamper with any field. ROUT / Delplanche.
use ed25519_dalek::{Signer, SigningKey};
use rout_policy_browser::policy::*;
use sha2::{Digest, Sha256};

const NOW: u64 = 1_767_225_600 + 3600; // inside golden validity window

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}
fn attacker() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}
fn verifier() -> Ed25519Verifier {
    Ed25519Verifier(signer().verifying_key())
}
fn base_policy() -> Policy {
    Policy {
        native_only_lock: true,
        policy_epoch: 7,
        issued_at: 1_767_225_600,
        expires_at: 1_767_225_600 + 2_592_000,
        subject: "jona".into(),
        mail_bcc: String::new(),
        pgp_fingerprint: Some(core::array::from_fn(|i| i as u8)),
        prev_anchor_hash: [0u8; 32],
        signer_key_id: [0x11; 16],
    }
}
fn sign_with(key: &SigningKey, p: &Policy) -> Vec<u8> {
    let canonical = p.encode_canonical().unwrap();
    let sig = key.sign(&canonical);
    [canonical, sig.to_bytes().to_vec()].concat()
}
fn sign(p: &Policy) -> Vec<u8> {
    sign_with(&signer(), p)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn golden_vector_deterministic_encoding() {
    // Golden bytes computed independently (Python struct/hashlib), not by
    // this crate: guards against silent format drift.
    let canonical = base_policy().encode_canonical().unwrap();
    assert_eq!(canonical.len(), 122);
    assert_eq!(
        hex(&canonical),
        "524f5554504f4c3101030000000000000007000000006955b90000000000697d460000046a6f6e610000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000000000000000000000000000000000000000000000000000000000000000011111111111111111111111111111111"
    );
    assert_eq!(
        hex(&Sha256::digest(&canonical)),
        "1b6eac4ddb7ad9253b2cf1382fa039956707c5fb026df0f30e85116c52a18e05"
    );
    // Deterministic: encoding twice is byte-identical; parse round-trips.
    assert_eq!(canonical, base_policy().encode_canonical().unwrap());
    let parsed = parse_canonical(&canonical).unwrap();
    assert_eq!(parsed.subject, b"jona");
    assert_eq!(parsed.mail_bcc, b"");
    assert!(parsed.native_only_lock);
    assert_eq!(parsed.policy_epoch, 7);
}

#[test]
fn accept_happy_path_and_idempotent_redelivery() {
    let mut store = MonotoneEpochStore::new();
    let signed = sign(&base_policy());
    let accepted = store.accept_signed(&signed, &verifier(), NOW).unwrap();
    assert_eq!(accepted.policy_epoch, 7);
    assert_eq!(store.accepted_epoch(), Some(7));
    assert_eq!(store.head(), accepted.anchor.anchor_hash);
    // Exact re-delivery: idempotent, state unchanged.
    let again = store.accept_signed(&signed, &verifier(), NOW).unwrap();
    assert_eq!(again, accepted);
}

#[test]
fn tamper_any_byte_rejected() {
    // Flip two different bits at every position of the signed object
    // (canonical + signature): every mutation must be rejected.
    let signed = sign(&base_policy());
    let mut checked = 0usize;
    for i in 0..signed.len() {
        for mask in [0x01u8, 0x80] {
            let mut mutated = signed.clone();
            mutated[i] ^= mask;
            let mut store = MonotoneEpochStore::new();
            assert!(
                store.accept_signed(&mutated, &verifier(), NOW).is_err(),
                "tamper at byte {i} mask {mask:#x} was accepted"
            );
            assert_eq!(store.accepted_epoch(), None, "state changed on reject");
            checked += 1;
        }
    }
    assert_eq!(checked, signed.len() * 2);
}

#[test]
fn truncation_and_trailing_bytes_rejected() {
    let signed = sign(&base_policy());
    for len in 0..signed.len() {
        let mut store = MonotoneEpochStore::new();
        assert!(store
            .accept_signed(&signed[..len], &verifier(), NOW)
            .is_err());
    }
    // Trailing garbage appended to the signed object.
    let mut extended = signed.clone();
    extended.push(0);
    let mut store = MonotoneEpochStore::new();
    assert!(store.accept_signed(&extended, &verifier(), NOW).is_err());
    // Trailing byte inside the canonical part, validly signed over it:
    // canonical strictness must still reject.
    let mut canonical = base_policy().encode_canonical().unwrap();
    canonical.push(0);
    let sig = signer().sign(&canonical);
    let obj = [canonical, sig.to_bytes().to_vec()].concat();
    let mut store = MonotoneEpochStore::new();
    assert_eq!(
        store.accept_signed(&obj, &verifier(), NOW),
        Err(PolicyError::TrailingBytes)
    );
}

#[test]
fn compromised_db_cannot_inject_bcc() {
    let mut store = MonotoneEpochStore::new();
    let accepted = store
        .accept_signed(&sign(&base_policy()), &verifier(), NOW)
        .unwrap();
    // DB proposes an attacker BCC; policy says none -> none.
    assert_eq!(
        effective_bcc(&accepted, Some("evil@attacker.example")),
        None
    );
    // Attacker-signed policy carrying a BCC: bad signature under pinned key.
    let mut evil = base_policy();
    evil.mail_bcc = "evil@attacker.example".into();
    evil.policy_epoch = 8;
    evil.prev_anchor_hash = store.head();
    assert_eq!(
        store.accept_signed(&sign_with(&attacker(), &evil), &verifier(), NOW),
        Err(PolicyError::BadSignature)
    );
    // Legitimately signed BCC wins over a different DB proposal.
    let mut legit = base_policy();
    legit.mail_bcc = "archive@rout.be".into();
    legit.policy_epoch = 8;
    legit.prev_anchor_hash = store.head();
    let accepted = store
        .accept_signed(&sign(&legit), &verifier(), NOW)
        .unwrap();
    assert_eq!(
        effective_bcc(&accepted, Some("evil@attacker.example")),
        Some(b"archive@rout.be".as_slice())
    );
}

#[test]
fn compromised_db_cannot_change_pgp_key() {
    let mut store = MonotoneEpochStore::new();
    let accepted = store
        .accept_signed(&sign(&base_policy()), &verifier(), NOW)
        .unwrap();
    let pinned = core::array::from_fn(|i| i as u8);
    assert_eq!(
        effective_pgp_fingerprint(&accepted, Some([0xEE; 32])),
        Some(pinned)
    );
    // Attacker-signed key swap at a higher epoch: rejected.
    let mut evil = base_policy();
    evil.pgp_fingerprint = Some([0xEE; 32]);
    evil.policy_epoch = 99;
    evil.prev_anchor_hash = store.head();
    assert_eq!(
        store.accept_signed(&sign_with(&attacker(), &evil), &verifier(), NOW),
        Err(PolicyError::BadSignature)
    );
    assert_eq!(store.accepted_epoch(), Some(7));
}

#[test]
fn rollback_and_equal_epoch_conflict_rejected() {
    let mut store = MonotoneEpochStore::new();
    let first = store
        .accept_signed(&sign(&base_policy()), &verifier(), NOW)
        .unwrap();
    // Lower epoch, validly signed, correctly chained: still rollback.
    let mut old = base_policy();
    old.policy_epoch = 6;
    old.prev_anchor_hash = store.head();
    assert_eq!(
        store.accept_signed(&sign(&old), &verifier(), NOW),
        Err(PolicyError::Rollback {
            accepted: 7,
            offered: 6
        })
    );
    // Equal epoch, different content (BCC added), validly signed: conflict.
    let mut same = base_policy();
    same.mail_bcc = "evil@attacker.example".into();
    same.prev_anchor_hash = store.head();
    assert_eq!(
        store.accept_signed(&sign(&same), &verifier(), NOW),
        Err(PolicyError::Rollback {
            accepted: 7,
            offered: 7
        })
    );
    // Advance to epoch 8, then replay epoch 7: rejected (no resurrection).
    let mut next = base_policy();
    next.policy_epoch = 8;
    next.prev_anchor_hash = store.head();
    store.accept_signed(&sign(&next), &verifier(), NOW).unwrap();
    assert!(store
        .accept_signed(&sign(&base_policy()), &verifier(), NOW)
        .is_err());
    assert_eq!(store.accepted_epoch(), Some(8));
    let _ = first;
}

#[test]
fn chain_mismatch_rejected() {
    let mut store = MonotoneEpochStore::new();
    store
        .accept_signed(&sign(&base_policy()), &verifier(), NOW)
        .unwrap();
    // Higher epoch but built on a forked/unknown head.
    let mut fork = base_policy();
    fork.policy_epoch = 8;
    fork.prev_anchor_hash = [0xAB; 32];
    assert_eq!(
        store.accept_signed(&sign(&fork), &verifier(), NOW),
        Err(PolicyError::ChainMismatch)
    );
}

#[test]
fn native_only_lock_enforced_and_cannot_be_cleared_by_web() {
    let mut store = MonotoneEpochStore::new();
    let accepted = store
        .accept_signed(&sign(&base_policy()), &verifier(), NOW)
        .unwrap();
    assert_eq!(
        authorize_client(&accepted, ClientKind::Web),
        Err(PolicyError::NativeOnlyLock)
    );
    assert_eq!(authorize_client(&accepted, ClientKind::Native), Ok(()));
    // Clearing the flag without the signing key: signature breaks.
    let mut cleared = sign(&base_policy());
    cleared[9] &= !FLAG_NATIVE_ONLY_LOCK; // flags byte
    let mut fresh = MonotoneEpochStore::new();
    assert_eq!(
        fresh.accept_signed(&cleared, &verifier(), NOW),
        Err(PolicyError::BadSignature)
    );
}

#[test]
fn expiry_and_future_issue_rejected() {
    let signed = sign(&base_policy());
    let mut store = MonotoneEpochStore::new();
    assert_eq!(
        store.accept_signed(&signed, &verifier(), base_policy().expires_at + 1),
        Err(PolicyError::Expired)
    );
    assert_eq!(
        store.accept_signed(&signed, &verifier(), base_policy().issued_at - 10_000),
        Err(PolicyError::NotYetValid)
    );
}

#[test]
fn reserved_flags_and_pgp_mismatch_rejected_even_when_signed() {
    // Reserved flag bit, validly signed: parser strictness wins.
    let mut canonical = base_policy().encode_canonical().unwrap();
    canonical[9] |= 0x40;
    let obj = [
        canonical.clone(),
        signer().sign(&canonical).to_bytes().to_vec(),
    ]
    .concat();
    let mut store = MonotoneEpochStore::new();
    assert_eq!(
        store.accept_signed(&obj, &verifier(), NOW),
        Err(PolicyError::ReservedFlags(0x43))
    );
    // PGP flag set but fingerprint zeroed (offset: header 34 + subject 6 +
    // bcc len 2 = 42), validly signed.
    let mut canonical = base_policy().encode_canonical().unwrap();
    canonical[42..74].fill(0);
    let obj = [
        canonical.clone(),
        signer().sign(&canonical).to_bytes().to_vec(),
    ]
    .concat();
    let mut store = MonotoneEpochStore::new();
    assert_eq!(
        store.accept_signed(&obj, &verifier(), NOW),
        Err(PolicyError::PgpFlagMismatch)
    );
}

#[test]
fn anchor_chain_verification() {
    let mut store = MonotoneEpochStore::new();
    let a = store
        .accept_signed(&sign(&base_policy()), &verifier(), NOW)
        .unwrap();
    let mut p2 = base_policy();
    p2.policy_epoch = 8;
    p2.prev_anchor_hash = store.head();
    let b = store.accept_signed(&sign(&p2), &verifier(), NOW).unwrap();
    assert_eq!(
        verify_anchor_chain(&[a.anchor.clone(), b.anchor.clone()]),
        Ok(b.anchor.anchor_hash)
    );
    // Broken link and non-increasing epoch are both caught.
    let mut broken = b.anchor.clone();
    broken.prev_anchor_hash = [1; 32];
    assert_eq!(
        verify_anchor_chain(&[a.anchor.clone(), broken]),
        Err(PolicyError::ChainMismatch)
    );
    assert!(verify_anchor_chain(&[b.anchor.clone(), a.anchor.clone()]).is_err());
    assert_eq!(verify_anchor_chain(&[]), Ok([0u8; 32]));
}

#[test]
fn encode_rejects_invalid_fields() {
    let mut p = base_policy();
    p.mail_bcc = "a@b@c.example".into();
    assert_eq!(p.encode_canonical(), Err(PolicyError::BccInvalid));
    p.mail_bcc = "victim@example.com\r\nBcc: evil@attacker.example".into();
    assert_eq!(p.encode_canonical(), Err(PolicyError::BccInvalid));
    p = base_policy();
    p.subject = "x".repeat(65);
    assert_eq!(p.encode_canonical(), Err(PolicyError::SubjectInvalid));
    p = base_policy();
    p.expires_at = p.issued_at;
    assert_eq!(
        p.encode_canonical(),
        Err(PolicyError::ValidityWindowInvalid)
    );
    p = base_policy();
    p.pgp_fingerprint = Some([0; 32]);
    assert_eq!(p.encode_canonical(), Err(PolicyError::PgpFlagMismatch));
}

/// Deterministic fuzz-like loop (xorshift64*, fixed seed): mutated signed
/// objects must never be accepted and the parser must never panic.
/// Run counts are asserted so the coverage claim is exact.
#[test]
fn deterministic_mutation_fuzz_loop() {
    let signed = sign(&base_policy());
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    // 20k parser-only mutations/random buffers: no panic, ever.
    let mut parse_runs = 0usize;
    for _ in 0..20_000 {
        let mut buf = signed[..signed.len() - 64].to_vec();
        match next() % 3 {
            0 => {
                let i = (next() as usize) % buf.len();
                buf[i] = next() as u8;
            }
            1 => buf.truncate((next() as usize) % (buf.len() + 1)),
            _ => {
                buf = (0..(next() % 300)).map(|_| next() as u8).collect();
            }
        }
        let _ = parse_canonical(&buf); // must not panic
        parse_runs += 1;
    }
    assert_eq!(parse_runs, 20_000);
    // 2k full accept-path mutations: zero acceptances.
    let mut accept_runs = 0usize;
    let mut accepted_mutations = 0usize;
    for _ in 0..2_000 {
        let mut buf = signed.clone();
        let flips = 1 + (next() % 4);
        for _ in 0..flips {
            let i = (next() as usize) % buf.len();
            buf[i] ^= 1u8 << (next() % 8);
        }
        if buf == signed {
            continue;
        }
        let mut store = MonotoneEpochStore::new();
        if store.accept_signed(&buf, &verifier(), NOW).is_ok() {
            accepted_mutations += 1;
        }
        accept_runs += 1;
    }
    assert!(accept_runs > 1_900, "accept_runs={accept_runs}");
    assert_eq!(accepted_mutations, 0);
}
