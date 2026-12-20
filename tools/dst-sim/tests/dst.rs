//! DST harness tests: determinism, the 10,000-run sweep, mutant
//! detection with seed replay, and per-machine negative tests.

use dst_sim::{
    hex, run_many, run_seed, sha256, AuditOutbox, AuditReceiver, Mutant, Rng, SimStorage,
    SlotDrain, SlotError, SlotState, SplitMix64, Storage, TotpLockout, TotpOutcome,
    TOTP_LOCKOUT_MS, TOTP_MAX_FAILURES,
};

#[test]
fn sha256_known_vectors() {
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn same_seed_same_digest_different_seed_different_digest() {
    let a = run_seed(42, None).expect("seed 42 honest run");
    let b = run_seed(42, None).expect("seed 42 replay");
    assert_eq!(a, b, "same seed must reproduce the identical report");
    let c = run_seed(43, None).expect("seed 43 honest run");
    assert_ne!(a.digest, c.digest, "adjacent seeds must diverge");
}

#[test]
fn ten_thousand_runs_all_invariants_hold() {
    let (digest, appended) = run_many(0, 10_000, None).expect("10k honest runs");
    assert!(appended > 0, "runs must actually append audit entries");
    assert_ne!(digest, [0u8; 32]);
    // Aggregate digest stability across invocations is proven by CI
    // running the binary twice and diffing the summary lines.
}

#[test]
fn every_mutant_is_detected_and_its_seed_replays_the_failure() {
    for mutant in [
        Mutant::AdmitDuringDrain,
        Mutant::TotpBypassLockout,
        Mutant::AckBeforeApply,
    ] {
        let failure = run_many(0, 1_000, Some(mutant))
            .expect_err(&format!("mutant {} must be detected", mutant.name()));
        // The reported seed alone reproduces the identical failure.
        let replay =
            run_seed(failure.seed, Some(mutant)).expect_err("failing seed must replay as failure");
        assert_eq!(failure, replay, "seed replay must be identical");
        // And the same seed without the mutant is honest-green,
        // proving the mutant, not the seed, caused the failure.
        run_seed(failure.seed, None).expect("same seed honest run passes");
    }
}

#[test]
fn rng_is_deterministic_and_seed_sensitive() {
    let mut a = SplitMix64::new(7);
    let mut b = SplitMix64::new(7);
    let mut c = SplitMix64::new(8);
    for _ in 0..1_000 {
        assert_eq!(a.next_u64(), b.next_u64());
    }
    assert_ne!(SplitMix64::new(7).next_u64(), c.next_u64());
}

#[test]
fn slot_drain_negative_paths() {
    let mut slot = SlotDrain::new(1);
    slot.admit(1).unwrap();
    slot.admit(1).unwrap();
    // Stale generation is fenced even while active.
    assert!(matches!(
        slot.admit(0),
        Err(SlotError::StaleGeneration { .. })
    ));
    // Replaying the current generation as a drain is fenced too.
    assert!(matches!(
        slot.begin_drain(1),
        Err(SlotError::StaleGeneration { .. })
    ));
    slot.begin_drain(2).unwrap();
    assert_eq!(slot.state(), SlotState::Draining);
    // No new work while draining, at any generation.
    assert!(matches!(
        slot.admit(2),
        Err(SlotError::NotActive(SlotState::Draining))
    ));
    slot.complete_one().unwrap();
    assert_eq!(slot.state(), SlotState::Draining, "one still in flight");
    slot.complete_one().unwrap();
    assert_eq!(slot.state(), SlotState::Drained);
    // Completing past zero is an error, never an underflow.
    assert!(matches!(
        slot.complete_one(),
        Err(SlotError::NothingInFlight)
    ));
    slot.check_invariants().unwrap();
}

#[test]
fn totp_lockout_negative_paths() {
    let mut totp = TotpLockout::new();
    let t0 = 1_000_000;
    for i in 0..TOTP_MAX_FAILURES - 1 {
        assert_eq!(
            totp.verify("alice", false, t0 + i as u64),
            TotpOutcome::Denied
        );
    }
    // The failure that reaches the cap locks immediately.
    let locked = totp.verify("alice", false, t0 + 100);
    assert_eq!(
        locked,
        TotpOutcome::Locked {
            until_ms: t0 + 100 + TOTP_LOCKOUT_MS
        }
    );
    // A correct code during lockout is still denied. There is no
    // source-address input to rotate: the counter is per subject.
    assert!(matches!(
        totp.verify("alice", true, t0 + 200),
        TotpOutcome::Locked { .. }
    ));
    // Another subject is unaffected.
    assert_eq!(totp.verify("bob", true, t0 + 200), TotpOutcome::Allowed);
    // Clock rollback fails closed instead of shortening lockout.
    assert!(matches!(
        totp.verify("alice", true, t0),
        TotpOutcome::Locked { .. }
    ));
    // After expiry a correct code is allowed and resets the counter:
    // one new failure is Denied, not an instant re-lock.
    let after = t0 + 100 + TOTP_LOCKOUT_MS;
    assert_eq!(totp.verify("alice", true, after), TotpOutcome::Allowed);
    assert_eq!(totp.verify("alice", false, after + 1), TotpOutcome::Denied);
    totp.check_invariants(after + 1).unwrap();
}

#[test]
fn audit_outbox_negative_paths() {
    let mut outbox = AuditOutbox::new();
    let mut receiver = AuditReceiver::new();
    outbox.append(b"one".to_vec());
    outbox.append(b"two".to_vec());
    outbox.append(b"three".to_vec());
    outbox.verify_chain().unwrap();

    let pending: Vec<_> = outbox.pending().to_vec();
    // Out-of-order delivery buffers; watermark stays at zero.
    assert_eq!(receiver.receive(pending[1].clone()), 0);
    // Filling the gap applies the buffered entry too.
    assert_eq!(receiver.receive(pending[0].clone()), 2);
    // Duplicate delivery is a no-op.
    assert_eq!(receiver.receive(pending[0].clone()), 2);
    assert_eq!(receiver.receive(pending[2].clone()), 3);
    outbox.ack(3);
    receiver.check_invariants(&outbox).unwrap();

    // Tampering with a payload breaks the chain verification.
    outbox.tamper_payload_for_test(2, b"forged".to_vec());
    assert!(outbox.verify_chain().is_err());
}

#[test]
fn storage_crash_keeps_durable_drops_volatile() {
    let mut storage = SimStorage::default();
    storage.put_durable("k/durable", vec![1, 2, 3]);
    storage.put_volatile("k/volatile", vec![9]);
    storage.crash();
    assert_eq!(storage.get("k/durable"), Some([1, 2, 3].as_slice()));
    assert_eq!(storage.get("k/volatile"), None);
}
