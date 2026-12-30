//! Tier-Omega proof tests: published vectors first, then profile
//! negative controls. Every rejection path named in the docs has a test.

use rout_omega::{cbor, dnssec, hash, httpsig, onion, poisson};

// ---------- hash: published vectors ----------

#[test]
fn sha256_vectors() {
    assert_eq!(
        hash::hex(&hash::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hash::hex(&hash::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn hmac_rfc4231_case1_and2() {
    assert_eq!(
        hash::hex(&hash::hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hash::hex(&hash::hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn sha3_256_vectors() {
    assert_eq!(
        hash::hex(&hash::sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        hash::hex(&hash::sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
}

// ---------- poisson ----------

#[test]
fn poisson_mean_and_variance_match_exponential() {
    // Exp(mean=2): mean 2, variance 4. n=200k, deterministic seed.
    // Tolerances are >6 sigma of the sampling distribution.
    let mut s = poisson::Stream::new(0x5eed_2026_1230);
    let samples: Vec<f64> = (0..200_000).map(|_| s.exp_seconds(0.5)).collect();
    let st = poisson::stats(&samples);
    assert!((st.mean - 2.0).abs() < 0.05, "mean {}", st.mean);
    assert!((st.variance - 4.0).abs() < 0.25, "variance {}", st.variance);
    assert!(st.min >= 0.0);
}

#[test]
fn poisson_memoryless_tail_ratio() {
    // P(T > 2*mean) / P(T > mean) = exp(-1) ~= 0.3679 for exponential.
    let mut s = poisson::Stream::new(42);
    let n = 200_000;
    let (mut over1, mut over2) = (0usize, 0usize);
    for _ in 0..n {
        let t = s.exp_seconds(1.0);
        if t > 1.0 {
            over1 += 1;
        }
        if t > 2.0 {
            over2 += 1;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let ratio = over2 as f64 / over1 as f64;
    assert!((ratio - (-1f64).exp()).abs() < 0.02, "ratio {ratio}");
}

#[test]
fn poisson_truncation_counted_and_capped() {
    let policy = poisson::Policy {
        mean_seconds: 10.0,
        max_seconds: 30.0,
    };
    assert!((policy.truncation_probability() - (-3f64).exp()).abs() < 1e-12);
    let mut sched = poisson::Scheduler::new(7, policy).unwrap();
    for _ in 0..50_000 {
        let d = sched.next_delay();
        assert!(d.delay_seconds <= 30.0 && d.delay_seconds >= 0.0);
        assert_eq!(d.truncated, (d.delay_seconds - 30.0).abs() < f64::EPSILON);
    }
    #[allow(clippy::cast_precision_loss)]
    let observed = sched.truncated as f64 / sched.drawn as f64;
    assert!(
        (observed - policy.truncation_probability()).abs() < 0.01,
        "observed {observed}"
    );
}

#[test]
fn poisson_invalid_policy_rejected() {
    for p in [
        poisson::Policy {
            mean_seconds: 0.0,
            max_seconds: 10.0,
        },
        poisson::Policy {
            mean_seconds: -1.0,
            max_seconds: 10.0,
        },
        poisson::Policy {
            mean_seconds: f64::NAN,
            max_seconds: 10.0,
        },
        poisson::Policy {
            mean_seconds: 10.0,
            max_seconds: 5.0,
        },
        poisson::Policy {
            mean_seconds: 10.0,
            max_seconds: f64::INFINITY,
        },
    ] {
        assert!(poisson::Scheduler::new(1, p).is_err(), "{p:?}");
    }
}

#[test]
fn poisson_burst_offsets_monotonic_no_batch_edge() {
    let mut sched = poisson::Scheduler::new(
        99,
        poisson::Policy {
            mean_seconds: 5.0,
            max_seconds: 60.0,
        },
    )
    .unwrap();
    let offsets = sched.burst_offsets(1_000);
    assert!(offsets.windows(2).all(|w| w[1] >= w[0]));
    // No two emissions share an instant (continuous distribution).
    assert!(offsets.windows(2).all(|w| w[1] > w[0]));
}

#[test]
fn poisson_domain_streams_decorrelated_and_reproducible() {
    let a1 = poisson::domain_seed(1234, "Example.COM");
    let a2 = poisson::domain_seed(1234, "example.com");
    let b = poisson::domain_seed(1234, "other.example");
    assert_eq!(a1, a2, "domain case must not change the stream");
    assert_ne!(a1, b);
    let mut sa = poisson::Stream::new(a1);
    let mut sb = poisson::Stream::new(b);
    let n = 50_000;
    let (mut cov, mut va, mut vb) = (0.0, 0.0, 0.0);
    let xs: Vec<f64> = (0..n).map(|_| sa.next_unit()).collect();
    let ys: Vec<f64> = (0..n).map(|_| sb.next_unit()).collect();
    #[allow(clippy::cast_precision_loss)]
    let nf = f64::from(n);
    let ma = xs.iter().sum::<f64>() / nf;
    let mb = ys.iter().sum::<f64>() / nf;
    for (x, y) in xs.iter().zip(&ys) {
        cov += (x - ma) * (y - mb);
        va += (x - ma) * (x - ma);
        vb += (y - mb) * (y - mb);
    }
    let corr = cov / (va.sqrt() * vb.sqrt());
    assert!(corr.abs() < 0.02, "correlation {corr}");
}

// ---------- dnssec / rpki sentinel ----------

fn provider(name: &str, tag: u16) -> dnssec::ProviderKeys {
    dnssec::ProviderKeys {
        provider: name.into(),
        dnskey_tags: vec![tag],
        algorithms: vec![13],
        signs_union_dnskey: true,
        rrsig_seconds_to_expiry: 30 * 24 * 3600,
    }
}

fn parent(tags: Vec<u16>) -> dnssec::ParentDs {
    dnssec::ParentDs {
        ds_tags: tags,
        ds_algorithms: vec![13, 13],
        cds_matches_intended: true,
    }
}

#[test]
fn dnssec_healthy_multi_signer_passes() {
    let r = dnssec::evaluate_dnssec(
        &[provider("a", 1111), provider("b", 2222)],
        &parent(vec![1111, 2222]),
    );
    assert_eq!(r.verdict, dnssec::Verdict::Pass, "{:?}", r.findings);
}

#[test]
fn dnssec_single_provider_fails() {
    let r = dnssec::evaluate_dnssec(&[provider("a", 1111)], &parent(vec![1111]));
    assert_eq!(r.verdict, dnssec::Verdict::Fail);
}

#[test]
fn dnssec_provider_not_signing_union_fails() {
    let mut b = provider("b", 2222);
    b.signs_union_dnskey = false;
    let r = dnssec::evaluate_dnssec(&[provider("a", 1111), b], &parent(vec![1111, 2222]));
    assert_eq!(r.verdict, dnssec::Verdict::Fail);
}

#[test]
fn dnssec_dangling_ds_and_unanchored_provider_fail() {
    let r = dnssec::evaluate_dnssec(
        &[provider("a", 1111), provider("b", 2222)],
        &parent(vec![1111, 9999]),
    );
    assert_eq!(r.verdict, dnssec::Verdict::Fail);
    assert!(r.findings.iter().any(|f| f.contains("dangling DS")));
    assert!(r.findings.iter().any(|f| f.contains("no parent DS")));
}

#[test]
fn dnssec_expired_rrsig_fails_short_headroom_holds() {
    let mut b = provider("b", 2222);
    b.rrsig_seconds_to_expiry = -1;
    let r = dnssec::evaluate_dnssec(&[provider("a", 1111), b], &parent(vec![1111, 2222]));
    assert_eq!(r.verdict, dnssec::Verdict::Fail);
    let mut b = provider("b", 2222);
    b.rrsig_seconds_to_expiry = 3600;
    let r = dnssec::evaluate_dnssec(&[provider("a", 1111), b], &parent(vec![1111, 2222]));
    assert_eq!(r.verdict, dnssec::Verdict::Hold);
}

#[test]
fn dnssec_weak_algorithm_and_cds_mismatch_hold() {
    let mut b = provider("b", 2222);
    b.algorithms = vec![8]; // RSA/SHA-256: not in accepted set for new keys
    let mut p = parent(vec![1111, 2222]);
    p.cds_matches_intended = false;
    let r = dnssec::evaluate_dnssec(&[provider("a", 1111), b], &p);
    assert_eq!(r.verdict, dnssec::Verdict::Hold);
}

#[test]
fn rpki_invalid_fails_critical_notfound_holds_empty_holds() {
    let ann = |state, critical| dnssec::Announcement {
        prefix: "2001:db8::/48".into(),
        origin_asn: 64500,
        state,
        critical,
    };
    assert_eq!(
        dnssec::evaluate_rpki(&[ann(dnssec::RpkiState::Valid, true)]).verdict,
        dnssec::Verdict::Pass
    );
    assert_eq!(
        dnssec::evaluate_rpki(&[ann(dnssec::RpkiState::Invalid, false)]).verdict,
        dnssec::Verdict::Fail
    );
    assert_eq!(
        dnssec::evaluate_rpki(&[ann(dnssec::RpkiState::NotFound, true)]).verdict,
        dnssec::Verdict::Hold
    );
    assert_eq!(
        dnssec::evaluate_rpki(&[ann(dnssec::RpkiState::NotFound, false)]).verdict,
        dnssec::Verdict::Pass
    );
    assert_eq!(dnssec::evaluate_rpki(&[]).verdict, dnssec::Verdict::Hold);
    // Combine: worst wins.
    let combined = dnssec::combine(&[
        dnssec::evaluate_rpki(&[ann(dnssec::RpkiState::Valid, true)]),
        dnssec::evaluate_rpki(&[ann(dnssec::RpkiState::Invalid, true)]),
    ]);
    assert_eq!(combined.verdict, dnssec::Verdict::Fail);
}

// ---------- onion ----------

#[test]
fn onion_roundtrip_and_suffix() {
    let pubkey = [7u8; 32];
    let label = onion::label_for_pubkey(&pubkey);
    assert_eq!(label.len(), 56);
    let parsed = onion::parse_v3(&label).unwrap();
    assert_eq!(parsed.pubkey, pubkey);
    assert_eq!(onion::parse_v3(&format!("{label}.onion")).unwrap(), parsed);
}

#[test]
fn onion_rejects_tamper_v2_uppercase_version() {
    let label = onion::label_for_pubkey(&[7u8; 32]);
    let mut tampered = label.clone().into_bytes();
    tampered[10] = if tampered[10] == b'a' { b'b' } else { b'a' };
    assert!(onion::parse_v3(std::str::from_utf8(&tampered).unwrap()).is_err());
    assert!(onion::parse_v3("abcdefghijklmnop").is_err(), "v2 rejected");
    assert!(onion::parse_v3(&label.to_ascii_uppercase()).is_err());
    assert!(onion::parse_v3("").is_err());
    assert!(onion::parse_v3(&format!("{label}.onion.evil.example")).is_err());
}

#[test]
fn onion_policy_default_denies_all_gates_required() {
    let none = onion::OnionPolicy {
        static_only: false,
        no_auth: false,
        no_clearnet_redirect: false,
        key_in_custody: false,
        owner_approved: false,
    };
    assert!(!none.may_publish());
    let all = onion::OnionPolicy {
        static_only: true,
        no_auth: true,
        no_clearnet_redirect: true,
        key_in_custody: true,
        owner_approved: true,
    };
    assert!(all.may_publish());
    let mut missing_one = all;
    missing_one.owner_approved = false;
    assert!(!missing_one.may_publish());
}

// ---------- httpsig RFC 9421 ----------

// Synthetic test key: 32 bytes of 0x42. No literal key material in tree.
const KEY: &[u8; 32] = &[0x42; 32];

fn msg() -> httpsig::Message {
    httpsig::Message {
        method: "POST".into(),
        authority: "id.rout.be".into(),
        target_uri: "https://id.rout.be/verify".into(),
        request_target: "/verify".into(),
        headers: vec![
            ("content-digest".into(), "sha-256=:abc123=:".into()),
            ("content-type".into(), "application/json".into()),
        ],
    }
}

fn input() -> httpsig::SignatureInput {
    httpsig::parse_signature_input(
        "sig1=(\"@method\" \"@authority\" \"content-digest\");created=1700000000;expires=1700000300;keyid=\"rout-test-1\";alg=\"hmac-sha256\";nonce=\"n-1\"",
    )
    .unwrap()
}

#[test]
fn httpsig_signature_base_exact() {
    let base = httpsig::signature_base(&msg(), &input()).unwrap();
    assert_eq!(
        base,
        "\"@method\": POST\n\"@authority\": id.rout.be\n\"content-digest\": sha-256=:abc123=:\n\"@signature-params\": (\"@method\" \"@authority\" \"content-digest\");created=1700000000;expires=1700000300;keyid=\"rout-test-1\";alg=\"hmac-sha256\";nonce=\"n-1\""
    );
}

#[test]
fn httpsig_sign_verify_roundtrip() {
    let (si, sig) = httpsig::sign_hmac(&msg(), &input(), KEY);
    let verified = httpsig::verify_hmac(&msg(), &si, &sig, KEY, 1_700_000_100).unwrap();
    assert_eq!(verified.keyid, "rout-test-1");
}

#[test]
fn httpsig_tamper_wrong_key_and_method_reject() {
    let (si, sig) = httpsig::sign_hmac(&msg(), &input(), KEY);
    let mut m = msg();
    m.headers[0].1 = "sha-256=:evil=:".into();
    assert_eq!(
        httpsig::verify_hmac(&m, &si, &sig, KEY, 1_700_000_100),
        Err(httpsig::Error::BadSignature)
    );
    assert_eq!(
        httpsig::verify_hmac(&msg(), &si, &sig, &[0x43; 32], 1_700_000_100),
        Err(httpsig::Error::BadSignature)
    );
    let mut m = msg();
    m.method = "GET".into();
    assert_eq!(
        httpsig::verify_hmac(&m, &si, &sig, KEY, 1_700_000_100),
        Err(httpsig::Error::BadSignature)
    );
}

#[test]
fn httpsig_expiry_lifetime_and_future_created_reject() {
    let (si, sig) = httpsig::sign_hmac(&msg(), &input(), KEY);
    assert!(matches!(
        httpsig::verify_hmac(&msg(), &si, &sig, KEY, 1_700_000_301),
        Err(httpsig::Error::Expired(_))
    ));
    assert!(matches!(
        httpsig::verify_hmac(&msg(), &si, &sig, KEY, 1_699_999_000),
        Err(httpsig::Error::Expired(_))
    ));
    // Lifetime > 300s rejects even inside the window.
    let long = httpsig::parse_signature_input(
        "sig1=(\"@method\" \"@authority\" \"content-digest\");created=1700000000;expires=1700003600;keyid=\"k\";alg=\"hmac-sha256\";nonce=\"n\"",
    )
    .unwrap();
    let (si, sig) = httpsig::sign_hmac(&msg(), &long, KEY);
    assert!(matches!(
        httpsig::verify_hmac(&msg(), &si, &sig, KEY, 1_700_000_100),
        Err(httpsig::Error::Expired(_))
    ));
}

#[test]
fn httpsig_asymmetric_alg_fails_closed_never_passes() {
    for alg in [
        "ed25519",
        "ecdsa-p256-sha256",
        "rsa-pss-sha512",
        "none",
        "hs2019",
    ] {
        let header = format!(
            "sig1=(\"@method\" \"@authority\" \"content-digest\");created=1700000000;expires=1700000300;keyid=\"k\";alg=\"{alg}\";nonce=\"n\""
        );
        let r = httpsig::verify_hmac(&msg(), &header, "sig1=:AAAA:", KEY, 1_700_000_100);
        assert_eq!(
            r,
            Err(httpsig::Error::UnsupportedAlgorithm(alg.into())),
            "{alg}"
        );
    }
}

#[test]
fn httpsig_profile_requires_covered_and_params() {
    // Missing content-digest in covered list.
    let weak = httpsig::parse_signature_input(
        "sig1=(\"@method\" \"@authority\");created=1700000000;expires=1700000300;keyid=\"k\";alg=\"hmac-sha256\";nonce=\"n\"",
    )
    .unwrap();
    assert!(httpsig::signature_base(&msg(), &weak).is_err());
    // Missing nonce / unknown param / duplicate covered.
    assert!(httpsig::parse_signature_input(
        "sig1=(\"@method\" \"@authority\" \"content-digest\");created=1;expires=2;keyid=\"k\";alg=\"hmac-sha256\""
    )
    .is_err());
    assert!(httpsig::parse_signature_input(
        "sig1=(\"@method\" \"@authority\" \"content-digest\");created=1;expires=2;keyid=\"k\";alg=\"hmac-sha256\";nonce=\"n\";tag=\"x\""
    )
    .is_err());
    assert!(httpsig::parse_signature_input(
        "sig1=(\"@method\" \"@method\" \"@authority\" \"content-digest\");created=1;expires=2;keyid=\"k\";alg=\"hmac-sha256\";nonce=\"n\""
    )
    .is_err());
    // Short HMAC key rejects.
    let (si, sig) = httpsig::sign_hmac(&msg(), &input(), KEY);
    assert!(httpsig::verify_hmac(&msg(), &si, &sig, b"short", 1_700_000_100).is_err());
}

#[test]
fn httpsig_label_mismatch_and_bad_base64_reject() {
    let (si, _sig) = httpsig::sign_hmac(&msg(), &input(), KEY);
    assert!(httpsig::verify_hmac(&msg(), &si, "other=:AAAA:", KEY, 1_700_000_100).is_err());
    assert!(httpsig::verify_hmac(&msg(), &si, "sig1=:not base64!:", KEY, 1_700_000_100).is_err());
    assert!(httpsig::verify_hmac(&msg(), &si, "sig1=AAAA", KEY, 1_700_000_100).is_err());
}

// ---------- cbor / CDDL golden ----------

#[test]
fn cbor_golden_vectors_both_directions() {
    assert_eq!(cbor::verify_golden().unwrap(), 13);
}

#[test]
fn cbor_rejects_noncanonical_and_profile_violations() {
    let reject = [
        "1800",           // non-shortest-form 0
        "1900ff",         // non-shortest-form 255
        "9fff",           // indefinite array
        "5f",             // indefinite bytes
        "f93c00",         // float16 1.0: profile rejects floats
        "c000",           // tag 0: profile rejects tags
        "a201020103",     // duplicate map key 1
        "a2616201616102", // map keys out of deterministic order
        "830102",         // truncated
        "0102",           // trailing bytes
        "62fffe",         // invalid UTF-8 text
        "1c",             // reserved additional information
    ];
    for h in reject {
        assert!(
            cbor::decode(&hash::unhex(h).unwrap()).is_err(),
            "{h} must reject"
        );
    }
}

#[test]
fn cbor_map_key_sorting_on_encode() {
    // Insertion order differs from encoded-byte order; encode sorts.
    let v = cbor::Value::Map(vec![
        (cbor::Value::Text("b".into()), cbor::Value::Uint(2)),
        (cbor::Value::Text("a".into()), cbor::Value::Uint(1)),
    ]);
    assert_eq!(hash::hex(&cbor::encode(&v).unwrap()), "a2616101616202");
    // Duplicate keys error instead of overwriting.
    let dup = cbor::Value::Map(vec![
        (cbor::Value::Text("a".into()), cbor::Value::Uint(1)),
        (cbor::Value::Text("a".into()), cbor::Value::Uint(2)),
    ]);
    assert!(cbor::encode(&dup).is_err());
}

#[test]
fn cbor_depth_cap() {
    let mut v = cbor::Value::Uint(0);
    for _ in 0..40 {
        v = cbor::Value::Array(vec![v]);
    }
    assert!(cbor::encode(&v).is_err());
    let deep_hex = "81".repeat(40) + "00";
    assert!(cbor::decode(&hash::unhex(&deep_hex).unwrap()).is_err());
}
