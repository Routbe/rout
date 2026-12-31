#![forbid(unsafe_code)]
use rout_genesis_v0::{frost, mldsa_quorum, policy, provenance_json, steel_sk};

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

#[test]
fn steel_sk_roundtrip_and_tamper() {
    let (a, b) = steel_sk::encode(3, &seed(7), &seed(8));
    assert_eq!((a.len(), b.len()), (76, 76));
    assert_eq!(steel_sk::decode(&a, &b).unwrap(), (3, seed(7), seed(8)));
    // lowercase transcription accepted, mixed case refused
    assert!(steel_sk::decode(&a.to_lowercase(), &b.to_lowercase()).is_ok());
    let mut mixed = a.clone();
    mixed.replace_range(0..1, "r");
    assert!(steel_sk::decode(&mixed, &b).is_err());
    // single-char tamper caught by checksum
    let mut bad = a.clone().into_bytes();
    bad[20] = if bad[20] == b'Q' { b'P' } else { b'Q' };
    assert!(steel_sk::decode(std::str::from_utf8(&bad).unwrap(), &b).is_err());
    // halves from different plates refused
    let (_a2, b2) = steel_sk::encode(3, &seed(9), &seed(10));
    assert!(steel_sk::decode(&a, &b2).is_err());
    // A+A refused
    assert!(steel_sk::decode(&a, &a).is_err());
}

#[test]
fn frost_single_participant_only() {
    // This test process holds ONE participant. Full 2-of-3 runs
    // only as separate leg processes (scripts/cross_domain_sim.sh,
    // labelled simulation) or real cross-domain legs (BLOCKED).
    let mut p = frost::Participant::new(1, &seed(1)).unwrap();
    assert!(frost::Participant::new(0, &seed(1)).is_err());
    assert!(frost::Participant::new(4, &seed(1)).is_err());
    // Dealing to unknown peer pks: sealed shares are not plaintext.
    let peer_pks = [p.transport_pk, [9u8; 32], [8u8; 32]];
    // [9;32]/[8;32] may not decompress; use own pk for all peers in
    // this unit test of sealing shape only.
    let peer_pks = [p.transport_pk, p.transport_pk, p.transport_pk];
    let _ = peer_pks;
    let d = p
        .deal(&[p.transport_pk; 3], &[seed(9), seed(10), seed(11)])
        .unwrap();
    assert_eq!(d.dealer_id, 1);
    // Assembling from only own dealing repeated must fail Feldman
    // for wrong dealer set is not checked here; partial before
    // assembly must refuse.
    let msg = b"hello genesis";
    let commits = [
        p.nonce_commitments(&seed(9), msg),
        p.nonce_commitments(&seed(9), msg),
    ];
    assert!(
        p.partial_sign(&seed(9), [1, 2], &commits, &[0u8; 32], msg)
            .is_err(),
        "no share assembled"
    );
    // Own-share assembly from 3 copies of own dealing is a
    // degenerate rehearsal of the Feldman gate only (same dealer
    // thrice is NOT a genesis and policy tests below refuse it).
    let dealings = [
        frost::Dealing {
            dealer_id: 1,
            commitments: d.commitments,
            sealed: d.sealed,
        },
        frost::Dealing {
            dealer_id: 1,
            commitments: d.commitments,
            sealed: d.sealed,
        },
        frost::Dealing {
            dealer_id: 1,
            commitments: d.commitments,
            sealed: d.sealed,
        },
    ];
    assert!(p.assemble_own_share(&dealings).is_ok());
}

#[test]
fn cross_domain_policy() {
    use rout_genesis_v0::domain::*;
    let leg = |kind, domain: &str, id, shares, avail| LegAttestation {
        leg: kind,
        domain_id: domain.into(),
        participant_id: id,
        shares_held: shares,
        really_available: avail,
    };
    let good = vec![
        leg(
            LegKind::GithubOidcSlsa,
            "github-oidc:Routbe/rout",
            1,
            1,
            true,
        ),
        leg(LegKind::IndependentBuildEuKms, "eu-kms:key-1", 2, 1, true),
        leg(LegKind::OwnerDeviceEnclave, "owner-strongbox", 3, 1, true),
    ];
    assert_eq!(
        validate_genesis(&good).unwrap(),
        GenesisStatus::ReadyCrossDomain
    );
    // Missing real availability -> BLOCKED/OWNER-ONLY, never ready.
    let mut blocked = good.clone();
    blocked[1].really_available = false;
    assert_eq!(
        validate_genesis(&blocked).unwrap(),
        GenesisStatus::BlockedOwnerOnly
    );
    let mut blocked2 = good.clone();
    blocked2[2].really_available = false;
    assert_eq!(
        validate_genesis(&blocked2).unwrap(),
        GenesisStatus::BlockedOwnerOnly
    );
    // >=2 shares in one domain refused outright.
    let mut coloc = good.clone();
    coloc[0].shares_held = 2;
    assert!(validate_genesis(&coloc).is_err());
    // Sandbox/agent as holder refused outright.
    let mut sb = good.clone();
    sb[2].leg = LegKind::SandboxAgent;
    assert!(validate_genesis(&sb).is_err());
    // Same domain twice refused.
    let mut dup = good.clone();
    dup[1].domain_id = dup[0].domain_id.clone();
    assert!(validate_genesis(&dup).is_err());
    // Observed from sandbox: never ready.
    let observed: Vec<LegAttestation> = observed_leg_availability()
        .iter()
        .enumerate()
        .map(|(i, (k, a, _))| leg(*k, &format!("obs-{i}"), (i + 1) as u64, 1, *a))
        .collect();
    assert_eq!(
        validate_genesis(&observed).unwrap(),
        GenesisStatus::BlockedOwnerOnly
    );
}

#[test]
fn mldsa_quorum_negatives() {
    let pks = [
        mldsa_quorum::public_key(&seed(21)),
        mldsa_quorum::public_key(&seed(22)),
        mldsa_quorum::public_key(&seed(23)),
    ];
    let msg = b"quorum";
    let s0 = mldsa_quorum::sign(&seed(21), &seed(31), msg).unwrap();
    let s1 = mldsa_quorum::sign(&seed(22), &seed(32), msg).unwrap();
    assert!(mldsa_quorum::verify_quorum(&pks, &[(0, s0.clone()), (1, s1.clone())], msg).is_ok());
    assert!(
        mldsa_quorum::verify_quorum(&pks, &[(0, s0.clone())], msg).is_err(),
        "1-of-3 refused"
    );
    assert!(
        mldsa_quorum::verify_quorum(&pks, &[(0, s0.clone()), (0, s0.clone())], msg).is_err(),
        "duplicate refused"
    );
    let mut bad = s1.clone();
    bad[100] ^= 1;
    assert!(
        mldsa_quorum::verify_quorum(&pks, &[(0, s0), (1, bad)], msg).is_err(),
        "invalid poisons"
    );
}

#[test]
fn policy_negatives() {
    let now = 1_767_225_600u64;
    // TUF: >180d refused, hardware claim refused, wrong tier refused
    let cust = [seed(71), seed(72), seed(73)];
    let pks = [
        policy::sign_ed(&cust[0], b"").0,
        policy::sign_ed(&cust[1], b"").0,
        policy::sign_ed(&cust[2], b"").0,
    ];
    let mk = |tier: &str, hw: bool, days: u64| policy::TufRootV0 {
        version: 1,
        assurance_tier: tier.into(),
        hardware_claim: hw,
        issued_unix: now,
        expires_unix: now + days * 86_400,
        threshold: 2,
        custodian_pks: pks,
    };
    let sigs = |r: &policy::TufRootV0| {
        vec![
            (0usize, policy::sign_ed(&cust[0], &r.canonical()).1),
            (1, policy::sign_ed(&cust[1], &r.canonical()).1),
        ]
    };
    let ok = mk(policy::TIER_V0, false, 180);
    assert!(ok.verify(&sigs(&ok), now).is_ok());
    let long = mk(policy::TIER_V0, false, 181);
    assert!(long.verify(&sigs(&long), now).is_err());
    let hw = mk(policy::TIER_V0, true, 180);
    assert!(hw.verify(&sigs(&hw), now).is_err());
    let tier = mk("hardware-2of3-v1", false, 180);
    assert!(tier.verify(&sigs(&tier), now).is_err());
    assert!(ok.verify(&sigs(&ok)[..1], now).is_err(), "1 sig refused");
    assert!(
        ok.verify(&sigs(&ok), now + 181 * 86_400).is_err(),
        "expired refused"
    );

    // Witness timelock + monotonic + quorum
    let w = [seed(61), seed(62), seed(63)];
    let wpks = [
        policy::sign_ed(&w[0], b"").0,
        policy::sign_ed(&w[1], b"").0,
        policy::sign_ed(&w[2], b"").0,
    ];
    let cp = policy::Checkpoint {
        origin: "rout.be/log".into(),
        tree_size: 5,
        root: [9; 32],
        timestamp_unix: now,
        unlock_unix: now + 60,
    };
    let cos: Vec<(usize, [u8; 64])> = [0usize, 1]
        .iter()
        .map(|&i| (i, policy::sign_ed(&w[i], &cp.canonical()).1))
        .collect();
    assert!(
        policy::verify_witness(&wpks, &cp, &cos, 4, now).is_err(),
        "timelock"
    );
    assert!(
        policy::verify_witness(&wpks, &cp, &cos, 5, now + 60).is_err(),
        "not monotonic"
    );
    assert!(
        policy::verify_witness(&wpks, &cp, &cos[..1], 4, now + 60).is_err(),
        "1 cosig"
    );
    assert!(policy::verify_witness(&wpks, &cp, &cos, 4, now + 60).is_ok());

    // Builder quorum: same issuer twice refused
    let digest = [3u8; 32];
    let mut atts = Vec::new();
    let mut trusted = Vec::new();
    for (i, builder) in ["builder-a", "builder-b"].iter().enumerate() {
        let mut att = policy::BuilderAttestation {
            issuer: "https://same.example".into(),
            subject: "s".into(),
            builder: builder.to_string(),
            artifact_sha256: digest,
            expires_unix: now + 60,
            sig: [0; 64],
        };
        let (pk, sig) = policy::sign_ed(&seed(50 + i as u8), &att.canonical());
        att.sig = sig;
        trusted.push((*builder, "https://same.example", pk));
        atts.push(att);
    }
    assert!(
        policy::verify_builder_quorum(&trusted, &atts, &digest, now).is_err(),
        "1 issuer refused"
    );
    assert!(
        policy::verify_builder_quorum(&trusted, &atts, &[4; 32], now).is_err(),
        "digest refused"
    );
}

#[test]
fn ratchet_exhaustive() {
    for attested in [false, true] {
        let mut r = policy::Ratchet::new_v0();
        assert_eq!(
            r.transition(policy::Tier::V1Hardware, attested).is_ok(),
            attested
        );
        if attested {
            assert!(r.downgrade_refused_forever);
            assert!(r.transition(policy::Tier::V0Software, true).is_err());
            assert!(r.transition(policy::Tier::V0Software, false).is_err());
            assert_eq!(r.tier, policy::Tier::V1Hardware);
        }
    }
}

#[test]
fn provenance_never_hardware() {
    let p = provenance_json("ab".repeat(32).as_str(), &["builder-a"], 1);
    assert!(p.contains("\"hardware_claim\":false"));
    assert!(p.contains("cross-domain-genesis-v0"));
    assert!(!p.contains("\"hardware_claim\":true"));
}

#[test]
fn rout_verify_rfc8032_vector() {
    // RFC 8032 TEST 1 (empty message), independent vector.
    let pk: [u8; 32] = rout_genesis_v0::hex_decode(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap().try_into().unwrap();
    let sig: [u8; 64] = rout_genesis_v0::hex_decode(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").unwrap().try_into().unwrap();
    assert!(frost::verify(&pk, b"", &sig));
    assert!(!frost::verify(&pk, b"x", &sig));
}
