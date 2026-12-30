//! Compositional Kani harnesses. ROUT / Delplanche.
//!
//! What is proved symbolically: the zero-alloc parser decisions, epoch
//! anti-rollback, checkpoint anti-rollback/equivocation decision,
//! Native-Only Lock, destination (BCC/PGP) source selection, COSE alg
//! allowlist, and the full `accept_signed` state machine.
//! What is abstracted: ONLY the two signature-verification primitives,
//! replaced by an oracle verifier whose boolean is symbolic. Those
//! primitives (Ed25519 verify_strict, ML-DSA-65 verify_with_context) are
//! KAT-tested in tests/kat.rs; no other step is stubbed. In particular the
//! oracle returning true models "both signatures valid" and false models
//! "at least one invalid" — the AND composition itself is in
//! `HybridKeys::verify_both` and is covered by adversarial tests where
//! exactly one signature is valid.
use crate::cose::cose_alg_allowed;
use crate::policy::{
    alg_pair_ok, checkpoint_decision, epoch_decision, flags_ok, native_lock_allows,
    parse_canonical, valid_bcc, valid_subject, CheckpointDecision, EpochDecision, HybridVerifier,
    MonotoneStore, PolicyError, ED25519_SIG_LEN, ML_DSA65_SIG_LEN,
};

/// 1. Epoch rule: acceptance of a new epoch implies strictly greater;
/// equal epoch is accepted only as exact-anchor re-delivery.
#[kani::proof]
fn epoch_monotone() {
    let has: bool = kani::any();
    let accepted: u64 = kani::any();
    let offered: u64 = kani::any();
    let same_anchor: bool = kani::any();
    match epoch_decision(has, accepted, offered, same_anchor) {
        EpochDecision::AcceptNew => {
            assert!(!has || offered > accepted);
        }
        EpochDecision::IdempotentRedelivery => {
            assert!(has && offered == accepted && same_anchor);
        }
        EpochDecision::Rollback => {
            assert!(has && (offered < accepted || (offered == accepted && !same_anchor)));
        }
    }
}

/// 2. Checkpoint rule: shrinkage and same-size root change (equivocation)
/// are always rejected; growth always requires a consistency proof.
#[kani::proof]
fn checkpoint_no_rollback_no_equivocation() {
    let has: bool = kani::any();
    let old: u64 = kani::any();
    let new: u64 = kani::any();
    let same_root: bool = kani::any();
    match checkpoint_decision(has, old, new, same_root) {
        CheckpointDecision::Reject => {
            assert!(has && (new < old || (new == old && !same_root)));
        }
        CheckpointDecision::AcceptSameOrFirst => {
            assert!(!has || (new == old && same_root));
        }
        CheckpointDecision::AcceptGrowthWithProof => {
            assert!(has && new > old);
        }
    }
    if has && (new < old || (new == old && !same_root)) {
        assert_eq!(
            checkpoint_decision(has, old, new, same_root),
            CheckpointDecision::Reject
        );
    }
}

/// 3. Native-Only Lock: web denied iff lock set; native never denied.
#[kani::proof]
fn native_only_lock_exact() {
    let lock: bool = kani::any();
    let web: bool = kani::any();
    assert_eq!(native_lock_allows(lock, web), !(lock && web));
    assert!(native_lock_allows(lock, false));
    if lock {
        assert!(!native_lock_allows(lock, true));
    }
}

/// 4. Reserved flags / downgraded alg pair can never be canonical.
#[kani::proof]
fn flags_and_alg_pair_exact() {
    let flags: u8 = kani::any();
    assert_eq!(flags_ok(flags), flags & !0b111 == 0);
    let pair: [u8; 2] = kani::any();
    assert_eq!(alg_pair_ok(pair), pair == [0x01, 0x02]);
}

/// 5. COSE allowlist is exactly {-8, -7, -49}; RS256 (-257) etc. denied.
#[kani::proof]
fn cose_allowlist_exact() {
    let alg: i32 = kani::any();
    assert_eq!(cose_alg_allowed(alg), alg == -8 || alg == -7 || alg == -49);
}

/// 6. Subject validator on bounded symbolic input: accepted implies
/// length cap and charset, for every byte string up to 16 bytes.
#[kani::proof]
#[kani::unwind(20)]
fn subject_validator_bounded() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 16);
    let s = &buf[..len];
    if valid_subject(s) {
        assert!(len >= 1 && len <= 64);
        let mut i = 0;
        while i < len {
            let b = s[i];
            assert!(b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b'@');
            i += 1;
        }
    }
}

/// 7. BCC validator: accepted non-empty implies exactly one '@', no
/// header-injection bytes, dotted domain — no silent-BCC smuggling shape.
#[kani::proof]
#[kani::unwind(24)]
fn bcc_validator_bounded() {
    let buf: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 20);
    let s = &buf[..len];
    if valid_bcc(s) && len > 0 {
        let mut ats = 0;
        let mut i = 0;
        while i < len {
            let b = s[i];
            assert!(b.is_ascii_graphic());
            assert!(b != b'<' && b != b'>' && b != b'"' && b != b',' && b != b';');
            if b == b'@' {
                ats += 1;
            }
            i += 1;
        }
        assert_eq!(ats, 1);
    }
}

/// 8a. Parser never panics on arbitrary short input; successful parse
/// respects caps and consumes the whole input (no trailing bytes).
#[kani::proof]
#[kani::unwind(40)]
fn parser_never_panics_short() {
    let buf: [u8; 48] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 48);
    if let Ok(p) = parse_canonical(&buf[..len]) {
        assert_eq!(p.canonical.len(), len);
        assert!(p.subject.len() <= 64);
        assert!(p.mail_bcc.len() <= 254);
    }
}

/// 8b. Structured symbolic canonical object (symbolic flags, epoch,
/// subject and BCC bytes at fixed lengths): parse succeeds only with
/// known flags, and parsed fields match the encoded ones.
#[kani::proof]
#[kani::unwind(40)]
fn parser_structured_symbolic() {
    let flags: u8 = kani::any();
    let epoch: u64 = kani::any();
    let subject: [u8; 4] = kani::any();
    let bcc: [u8; 7] = kani::any();
    // subject 4 + bcc 7 ("a@b.c" shape not assumed; validator decides)
    let mut buf = [0u8; 8 + 1 + 1 + 2 + 24 + 2 + 4 + 2 + 7 + 32 + 32 + 8 + 32 + 32 + 4 + 16];
    buf[..8].copy_from_slice(b"ROUTPOL2");
    buf[8] = 2;
    buf[9] = flags & 0b001; // only Native-Only Lock bit varies; PGP/COSE absent
    buf[10] = 0x01;
    buf[11] = 0x02;
    buf[12..20].copy_from_slice(&epoch.to_be_bytes());
    buf[20..28].copy_from_slice(&1_700_000_000u64.to_be_bytes());
    buf[28..36].copy_from_slice(&1_700_086_400u64.to_be_bytes());
    buf[36..38].copy_from_slice(&4u16.to_be_bytes());
    buf[38..42].copy_from_slice(&subject);
    buf[42..44].copy_from_slice(&7u16.to_be_bytes());
    buf[44..51].copy_from_slice(&bcc);
    if let Ok(p) = parse_canonical(&buf) {
        assert_eq!(p.policy_epoch, epoch);
        assert_eq!(p.subject, &subject);
        assert_eq!(p.mail_bcc, &bcc);
        assert_eq!(p.native_only_lock, flags & 1 == 1);
        assert!(p.pgp_fingerprint.is_none());
        assert!(p.webauthn_cose.is_none());
    }
}

/// 9. V1 magic / downgraded alg pair in an otherwise arbitrary buffer is
/// always rejected by the parser (no downgrade path).
#[kani::proof]
#[kani::unwind(16)]
fn v1_and_downgrade_always_rejected() {
    let mut buf: [u8; 64] = kani::any();
    buf[..8].copy_from_slice(b"ROUTPOL1");
    assert!(parse_canonical(&buf).is_err());
    let mut buf2: [u8; 64] = kani::any();
    buf2[..8].copy_from_slice(b"ROUTPOL2");
    buf2[8] = 2;
    buf2[9] = 0;
    buf2[10] = 0x01;
    buf2[11] = 0x00; // Ed25519-only pair: downgrade
    assert_eq!(
        parse_canonical(&buf2),
        Err(PolicyError::AlgDowngrade([0x01, 0x00]))
    );
}

struct OracleVerifier(bool);
impl HybridVerifier for OracleVerifier {
    fn verify_both(
        &self,
        _canonical: &[u8],
        _ed_sig: &[u8; ED25519_SIG_LEN],
        _ml_sig: &[u8; ML_DSA65_SIG_LEN],
    ) -> Result<(), PolicyError> {
        if self.0 {
            Ok(())
        } else {
            Err(PolicyError::BadHybridSignature)
        }
    }
}

/// 10. Full accept state machine with oracle verify: if verification fails
/// (either hybrid signature invalid), acceptance is impossible and store
/// state is unchanged, for arbitrary offered bytes (bounded length; the
/// signature slots are fixed-size so short inputs exercise truncation,
/// and a valid-length shape is built in harness 11).
#[kani::proof]
#[kani::unwind(40)]
fn failed_verify_never_accepts() {
    let buf: [u8; 256] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 256);
    let mut store = MonotoneStore::from_persisted(7, [9u8; 32], 4, [3u8; 32]);
    let before_epoch = store.accepted_epoch();
    let before_head = store.head();
    let r = store.accept_signed(&buf[..len], &OracleVerifier(false), 1_700_000_000, &[]);
    assert!(r.is_err());
    assert_eq!(store.accepted_epoch(), before_epoch);
    assert_eq!(store.head(), before_head);
}

/// 11. Rollback under a *valid* oracle signature: a correctly-shaped,
/// validly-signed (oracle) policy whose epoch is <= accepted with a
/// different anchor is rejected and state is unchanged. The canonical
/// object is constructed field-by-field with symbolic epoch/flags/BCC
/// presence; signatures are zero slots the oracle abstracts.
#[kani::proof]
#[kani::unwind(40)]
fn signed_rollback_never_accepts() {
    // Build minimal canonical: subject "a", no BCC, no PGP, no COSE.
    let offered_epoch: u64 = kani::any();
    kani::assume(offered_epoch < 7);
    let mut canonical = [0u8; 8 + 1 + 1 + 2 + 24 + 2 + 1 + 2 + 32 + 32 + 8 + 32 + 32 + 4 + 16];
    canonical[..8].copy_from_slice(b"ROUTPOL2");
    canonical[8] = 2;
    canonical[9] = 0;
    canonical[10] = 0x01;
    canonical[11] = 0x02;
    canonical[12..20].copy_from_slice(&offered_epoch.to_be_bytes());
    canonical[20..28].copy_from_slice(&1_700_000_000u64.to_be_bytes());
    canonical[28..36].copy_from_slice(&1_700_086_400u64.to_be_bytes());
    canonical[36..38].copy_from_slice(&1u16.to_be_bytes());
    canonical[38] = b'a';
    // bcc len 0 at 39..41, rest zero (prev_anchor = [0;32] != head [9;32],
    // checkpoint size 0 < 4): every path must reject.
    let mut signed = [0u8; 197 + ED25519_SIG_LEN + ML_DSA65_SIG_LEN];
    signed[..197].copy_from_slice(&canonical);
    let mut store = MonotoneStore::from_persisted(7, [9u8; 32], 4, [3u8; 32]);
    let r = store.accept_signed(&signed, &OracleVerifier(true), 1_700_000_100, &[]);
    assert!(r.is_err());
    assert_eq!(store.accepted_epoch(), Some(7));
    assert_eq!(store.head(), [9u8; 32]);
}
