use p256::ecdsa::{signature::Signer, SigningKey};
use rout_enclave_leg2::*;

fn key() -> SigningKey {
    // RFC 6979 test scalar; test-only, never a production key.
    let x = hex_decode("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721").unwrap();
    SigningKey::from_slice(&x).unwrap()
}
fn sec1(k: &SigningKey) -> Vec<u8> {
    k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

struct Fixture {
    assertion: WebAuthnAssertion,
    policy: WebAuthnPolicy,
}
fn fixture(flags: u8, sign_count: u32, origin: &str, challenge: [u8; 32]) -> Fixture {
    let k = key();
    let cred = vec![0xAA; 32];
    let client = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
        b64url_encode(&challenge),
        origin
    )
    .into_bytes();
    let mut auth = Vec::new();
    auth.extend_from_slice(&sha256(b"rout.be"));
    auth.push(flags);
    auth.extend_from_slice(&sign_count.to_be_bytes());
    let signed = [auth.as_slice(), &sha256(&client)].concat();
    let sig: p256::ecdsa::DerSignature = k.sign(&signed);
    Fixture {
        assertion: WebAuthnAssertion {
            credential_id: cred.clone(),
            authenticator_data: auth,
            client_data_json: client,
            signature_der: sig.as_bytes().to_vec(),
        },
        policy: WebAuthnPolicy {
            rp_id: "rout.be".into(),
            allowed_origins: vec!["https://rout.be".into()],
            expected_challenge: challenge,
            require_user_verification: true,
            prev_sign_count: 41,
            pinned_credential_id: cred,
            public_key_sec1: sec1(&k),
        },
    }
}

#[test]
fn webauthn_happy_path_uv_and_counter() {
    let f = fixture(0x05, 42, "https://rout.be", [7u8; 32]); // UP|UV
    let v = verify_webauthn_assertion(&f.assertion, &f.policy).unwrap();
    assert_eq!(v.sign_count, 42);
    assert!(v.user_verified);
}

#[test]
fn webauthn_negatives_fail_closed() {
    // UV missing
    let f = fixture(0x01, 42, "https://rout.be", [7u8; 32]);
    assert_eq!(
        verify_webauthn_assertion(&f.assertion, &f.policy),
        Err(Reject::UserVerificationMissing)
    );
    // UP missing
    let f = fixture(0x04, 42, "https://rout.be", [7u8; 32]);
    assert_eq!(
        verify_webauthn_assertion(&f.assertion, &f.policy),
        Err(Reject::UserPresenceMissing)
    );
    // origin not allowed
    let f = fixture(0x05, 42, "https://evil.example", [7u8; 32]);
    assert_eq!(
        verify_webauthn_assertion(&f.assertion, &f.policy),
        Err(Reject::OriginNotAllowed)
    );
    // challenge replay / mismatch
    let mut f = fixture(0x05, 42, "https://rout.be", [7u8; 32]);
    f.policy.expected_challenge = [8u8; 32];
    assert_eq!(
        verify_webauthn_assertion(&f.assertion, &f.policy),
        Err(Reject::ChallengeMismatch)
    );
    // signCount rollback (cloned authenticator)
    let f = fixture(0x05, 41, "https://rout.be", [7u8; 32]);
    assert!(matches!(
        verify_webauthn_assertion(&f.assertion, &f.policy),
        Err(Reject::SignCountRollback { .. })
    ));
    // rpId mismatch
    let mut f = fixture(0x05, 42, "https://rout.be", [7u8; 32]);
    f.policy.rp_id = "other.example".into();
    assert_eq!(
        verify_webauthn_assertion(&f.assertion, &f.policy),
        Err(Reject::RpIdMismatch)
    );
    // unpinned credential
    let mut f = fixture(0x05, 42, "https://rout.be", [7u8; 32]);
    f.assertion.credential_id = vec![0xBB; 32];
    assert_eq!(
        verify_webauthn_assertion(&f.assertion, &f.policy),
        Err(Reject::CredentialNotPinned)
    );
    // tampered signature byte
    let mut f = fixture(0x05, 42, "https://rout.be", [7u8; 32]);
    let n = f.assertion.signature_der.len();
    f.assertion.signature_der[n - 1] ^= 1;
    assert!(verify_webauthn_assertion(&f.assertion, &f.policy).is_err());
}

#[test]
fn challenge_binding_and_window() {
    let a = derive_challenge("genesis-v0-leg2", &[1u8; 32], &[2u8; 32], 2000);
    assert_ne!(
        a,
        derive_challenge("other-purpose", &[1u8; 32], &[2u8; 32], 2000)
    );
    assert_ne!(
        a,
        derive_challenge("genesis-v0-leg2", &[9u8; 32], &[2u8; 32], 2000)
    );
    assert_ne!(
        a,
        derive_challenge("genesis-v0-leg2", &[1u8; 32], &[3u8; 32], 2000)
    );
    assert!(check_challenge_window(1500, 1400, 2000).is_ok());
    assert_eq!(
        check_challenge_window(2001, 1400, 2000),
        Err(Reject::ChallengeExpired)
    );
    assert_eq!(
        check_challenge_window(1500, 1000, 2000),
        Err(Reject::ChallengeTtlTooLong)
    );
}

#[test]
fn hardware_claim_fail_closed() {
    let aaguid = [1u8; 16];
    assert!(!hardware_claim_allowed("none", true, &aaguid, true));
    assert!(!hardware_claim_allowed("packed", true, &aaguid, false));
    assert!(!hardware_claim_allowed("packed", false, &aaguid, true));
    assert!(!hardware_claim_allowed("packed", true, &[0u8; 16], true));
    assert!(hardware_claim_allowed("tpm", true, &aaguid, true));
}

#[test]
fn cose_es256_roundtrip_and_rejects() {
    let k = key();
    let point = sec1(&k);
    let (x, y) = (&point[1..33], &point[33..65]);
    let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    cose.extend_from_slice(x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(y);
    assert_eq!(cose_es256_to_sec1(&cose).unwrap(), point);
    // alg -8 (EdDSA) must be refused by this ES256-only verifier
    let mut bad = cose.clone();
    bad[4] = 0x27;
    assert!(cose_es256_to_sec1(&bad).is_err());
    assert!(cose_es256_to_sec1(&cose[..cose.len() - 1]).is_err());
}

fn tpm_quote(challenge: [u8; 32], pcr0: [u8; 32], pcr7: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let k = key();
    let digest = sha256(&[pcr0.as_slice(), pcr7.as_slice()].concat());
    let mut a = Vec::new();
    a.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
    a.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
    a.extend_from_slice(&4u16.to_be_bytes());
    a.extend_from_slice(b"AKQN"); // qualifiedSigner TPM2B
    a.extend_from_slice(&32u16.to_be_bytes());
    a.extend_from_slice(&challenge); // extraData
    a.extend_from_slice(&123456u64.to_be_bytes()); // clock
    a.extend_from_slice(&1u32.to_be_bytes());
    a.extend_from_slice(&0u32.to_be_bytes());
    a.push(1); // safe
    a.extend_from_slice(&0x0001_0002u64.to_be_bytes()); // firmware
    a.extend_from_slice(&1u32.to_be_bytes()); // selection count
    a.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    a.push(3); // sizeOfSelect
    a.extend_from_slice(&[0b1000_0001, 0, 0]); // PCR 0 + 7
    a.extend_from_slice(&32u16.to_be_bytes());
    a.extend_from_slice(&digest);
    let sig: p256::ecdsa::Signature = k.sign(&a);
    let raw = sig.to_bytes();
    let mut s = Vec::new();
    s.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
    s.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    s.extend_from_slice(&32u16.to_be_bytes());
    s.extend_from_slice(&raw[..32]);
    s.extend_from_slice(&32u16.to_be_bytes());
    s.extend_from_slice(&raw[32..]);
    (a, s)
}

#[test]
fn tpm_quote_happy_and_negatives() {
    let (pcr0, pcr7) = ([0x11u8; 32], [0x77u8; 32]);
    let (attest, sig) = tpm_quote([5u8; 32], pcr0, pcr7);
    let policy = TpmPolicy {
        expected_challenge: [5u8; 32],
        required_pcrs_sha256: vec![0, 7],
        pcr_values_sha256: vec![(0, pcr0), (7, pcr7)],
        ak_public_key_sec1: sec1(&key()),
    };
    let v = verify_tpm_quote(&attest, &sig, &policy).unwrap();
    assert_eq!(v.pcrs, vec![0, 7]);
    // wrong challenge (replay)
    let mut p2 = TpmPolicy {
        expected_challenge: [6u8; 32],
        ..TpmPolicy {
            expected_challenge: [5u8; 32],
            required_pcrs_sha256: vec![0, 7],
            pcr_values_sha256: vec![(0, pcr0), (7, pcr7)],
            ak_public_key_sec1: sec1(&key()),
        }
    };
    assert_eq!(
        verify_tpm_quote(&attest, &sig, &p2),
        Err(Reject::TpmExtraDataMismatch)
    );
    // PCR value drift -> digest mismatch
    p2.expected_challenge = [5u8; 32];
    p2.pcr_values_sha256 = vec![(0, [0x99u8; 32]), (7, pcr7)];
    assert_eq!(
        verify_tpm_quote(&attest, &sig, &p2),
        Err(Reject::TpmPcrDigestMismatch)
    );
    // required PCR absent from policy requirement
    p2.pcr_values_sha256 = vec![(0, pcr0), (7, pcr7)];
    p2.required_pcrs_sha256 = vec![0, 4, 7];
    assert_eq!(
        verify_tpm_quote(&attest, &sig, &p2),
        Err(Reject::TpmRequiredPcrMissing(4))
    );
    // tampered magic / trailing bytes / signature
    let mut bad = attest.clone();
    bad[0] ^= 1;
    assert_eq!(
        verify_tpm_quote(&bad, &sig, &policy),
        Err(Reject::TpmMagicMismatch)
    );
    let mut bad = attest.clone();
    bad.push(0);
    assert!(verify_tpm_quote(&bad, &sig, &policy).is_err());
    let mut badsig = sig.clone();
    let n = badsig.len();
    badsig[n - 1] ^= 1;
    assert!(verify_tpm_quote(&attest, &badsig, &policy).is_err());
}

#[test]
fn parsers_never_panic_on_deterministic_garbage() {
    // xorshift64*, fixed seed: 50k inputs through every parser.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for _ in 0..50_000 {
        let len = (next() % 300) as usize;
        let buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        parse_anything_no_panic(&buf);
    }
}

#[test]
fn b64url_hex_roundtrip() {
    for data in [&b""[..], b"f", b"fo", b"foo", &[0xff, 0x00, 0xfe][..]] {
        assert_eq!(b64url_decode(&b64url_encode(data)).unwrap(), data);
        assert_eq!(hex_decode(&hex_encode(data)).unwrap(), data);
    }
    assert!(b64url_decode("a+b/").is_err()); // standard alphabet refused
    assert!(hex_decode("zz").is_err());
}

#[test]
fn fuzz_crash_cbor_huge_length_regression() {
    // Minimized libFuzzer crash from CI run 52964891634 (crash-2f5be9c1...):
    // COSE map -> skip() with a u64::MAX CBOR string length overflowed.
    let crash: Vec<u8> = [
        165, 38, 165, 123, 255, 255, 255, 255, 255, 255, 255, 255, 161, 161, 50,
    ]
    .to_vec();
    parse_anything_no_panic(&crash);
    assert!(cose_es256_to_sec1(&crash).is_err());
}
