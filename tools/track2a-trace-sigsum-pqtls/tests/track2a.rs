//! Track 2A tests: chaos traces, Zero-Muse-Key, Sigsum offline verifier
//! (real captured log data + negative tamper cases). ROUT / Delplanche.
use track2a::*;

const FIXTURE: &str = include_str!("../fixtures/sigsum-barreleye.txt");

#[test]
fn happy_ratchet_reaches_tier2() {
    let s = trace_happy();
    assert_eq!((s.accepted_epoch, s.accepted_tier, s.pin), (4, 2, 4));
    assert_eq!(s.shares_max, 1);
    assert!(s.events.iter().all(|e| e.shares_max <= 1));
    // hardware_claim is false throughout tier 0, true only from tier 1 on.
    for e in &s.events {
        if e.accepted_tier <= 0 {
            assert!(!e.hardware_claim, "tier0 hardware claim in {e:?}");
        }
    }
}

#[test]
fn chaos_is_deterministic_and_rejects_every_attack() {
    let a = trace_chaos(0x524f_5554_0000_0001);
    let b = trace_chaos(0x524f_5554_0000_0001);
    assert_eq!(a.trace_ndjson(), b.trace_ndjson());
    let rejects = a.events.iter().filter(|e| e.action == "reject").count();
    let accepts = a.events.iter().filter(|e| e.action == "accept").count();
    assert!(rejects >= 35, "chaos trace too tame: {rejects} rejects");
    assert_eq!(accepts, 4);
    // Accepted epochs strictly increase in the recorded trace.
    let mut last = 0;
    for e in a.events.iter().filter(|e| e.action == "accept") {
        assert!(e.epoch > last && e.variant == 0 && e.pin == e.epoch);
        last = e.epoch;
    }
    // A different seed still ratchets and still rejects everything bad.
    let c = trace_chaos(42);
    assert_eq!((c.accepted_epoch, c.accepted_tier), (4, 2));
}

#[test]
fn zero_muse_key_and_activate_tuf() {
    let s = trace_activate_tuf();
    assert_eq!(s.tuf_version, 3);
    let reasons: Vec<&str> = s.events.iter().map(|e| e.reason).collect();
    for want in [
        "zero-muse-key-shares",
        "tier0-hardware-claim",
        "tuf-duplicate-signer",
        "tuf-revoked-signer",
        "tuf-threshold",
    ] {
        assert!(reasons.contains(&want), "missing reject reason {want}");
    }
    assert_eq!(s.events.iter().filter(|e| e.action == "activate_reject").count(), 8);
    assert_eq!(s.events.iter().filter(|e| e.action == "activate_accept").count(), 1);
}

#[test]
fn ndjson_to_tla_roundtrip_shape() {
    let tla = ndjson_to_tla(&trace_happy().trace_ndjson()).unwrap();
    assert!(tla.contains("MODULE TraceData"));
    assert!(tla.contains("action |-> \"genesis\""));
    assert!(tla.contains("hardware_claim |-> FALSE"));
    assert!(ndjson_to_tla("{\"seq\":1}").is_err());
}

#[test]
fn sigsum_real_log_data_verifies_offline() {
    let f = parse_fixture(FIXTURE).unwrap();
    let report = verify_sigsum(&f).unwrap();
    assert_eq!(report.size, 296311);
    assert_eq!(report.witnesses_verified.len(), 3); // quorum is 2-of-3
    assert_eq!(report.cosignatures_present, 15);
    assert!(report.origin.starts_with("sigsum.org/v1/tree/"));
}

#[test]
fn sigsum_tampering_fails_closed() {
    // Root hash flip -> log signature / inclusion must break.
    let mut f = parse_fixture(FIXTURE).unwrap();
    f.root_hash[0] ^= 1;
    assert!(verify_sigsum(&f).is_err());
    // Inclusion node flip.
    let mut f = parse_fixture(FIXTURE).unwrap();
    f.inclusion_new[0][0] ^= 1;
    assert!(verify_sigsum(&f).is_err());
    // Consistency node flip.
    let mut f = parse_fixture(FIXTURE).unwrap();
    f.consistency[0][0] ^= 1;
    assert!(verify_sigsum(&f).is_err());
    // Leaf checksum flip -> leaf hash mismatch.
    let mut f = parse_fixture(FIXTURE).unwrap();
    f.leaf_checksum[0] ^= 1;
    assert!(verify_sigsum(&f).is_err());
    // Removing policy witnesses below quorum.
    let mut f = parse_fixture(FIXTURE).unwrap();
    let keep: Vec<_> = f
        .cosignatures
        .iter()
        .filter(|(kh, _, _)| *kh == sha256(&f.witnesses[0].1))
        .cloned()
        .collect();
    f.cosignatures = keep;
    assert!(verify_sigsum(&f).is_err());
    // Size lie.
    let mut f = parse_fixture(FIXTURE).unwrap();
    f.size += 1;
    assert!(verify_sigsum(&f).is_err());
}
