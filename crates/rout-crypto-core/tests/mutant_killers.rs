//! Boundary-exact tests that kill cargo-mutants survivors in the pure
//! policy modules (pkce, secret, session, fapi, hash). Assertions pin
//! exact values, error variants and both sides of every boundary, so
//! off-by-one, swapped-comparison and dropped-conjunct mutants fail.
//! Also runs under Miri (pure units only, default features).

use rout_crypto_core::fapi::{
    authorize_decision, grant_decision, par_decision, registration_decision, token_decision,
    AuthorizeCarrier, FapiClientShape, FapiDecision, Grant, SecurityProfile,
};
use rout_crypto_core::hash::{
    base64_encode, base64url_decode, base64url_encode, hex_encode, hkdf_expand, hkdf_extract,
    hkdf_sha256, hmac_sha256, sha256, sha256_parts, sha384, sha512,
};
use rout_crypto_core::pkce::{
    challenge_matches, pkce_byte_allowed, redirect_uri_registered, valid_pkce_value,
};
use rout_crypto_core::secret::SecretBytes;
use rout_crypto_core::session::{fresh, Session, SessionError};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn pkce_byte_set_is_exact_for_all_256_bytes() {
    for byte in 0u8..=255 {
        let expected = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        assert_eq!(pkce_byte_allowed(byte), expected, "byte {byte:#04x}");
    }
}

#[test]
fn pkce_length_boundaries_are_exact() {
    assert!(!valid_pkce_value(&"a".repeat(42)));
    assert!(valid_pkce_value(&"a".repeat(43)));
    assert!(valid_pkce_value(&"a".repeat(128)));
    assert!(!valid_pkce_value(&"a".repeat(129)));
    assert!(!valid_pkce_value(""));
    for punct in ['-', '.', '_', '~'] {
        let mut value = "a".repeat(42);
        value.push(punct);
        assert!(valid_pkce_value(&value), "punct {punct}");
    }
    for bad in ['+', '/', '=', ' ', '%', 'é'] {
        let mut value = "a".repeat(42);
        value.push(bad);
        assert!(!valid_pkce_value(&value), "bad {bad}");
    }
}

#[test]
fn challenge_matches_requires_both_well_formed_and_equal() {
    let ok = "a".repeat(43);
    assert!(challenge_matches(&ok, &ok));
    assert!(!challenge_matches(&ok, &"a".repeat(42)));
    assert!(!challenge_matches(&"a".repeat(42), &ok));
    assert!(!challenge_matches("", ""));
    let mut bad = "a".repeat(42);
    bad.push('+');
    assert!(!challenge_matches(&bad, &bad));
    let mut last_diff = "a".repeat(42);
    last_diff.push('b');
    assert!(!challenge_matches(&ok, &last_diff));
}

#[test]
fn redirect_match_is_byte_exact_over_the_whole_set() {
    let registered = ["https://a.example/cb", "https://b.example/cb"];
    assert!(redirect_uri_registered("https://a.example/cb", &registered));
    assert!(redirect_uri_registered("https://b.example/cb", &registered));
    assert!(!redirect_uri_registered("https://c.example/cb", &registered));
    assert!(!redirect_uri_registered("https://a.example/cb", &[]));
    assert!(!redirect_uri_registered("", &registered));
    assert!(redirect_uri_registered("", &[""]));
}

#[test]
fn secret_bytes_exact_semantics() {
    let empty = SecretBytes::new(vec![]);
    assert_eq!(empty.len(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.expose(), &[] as &[u8]);
    assert!(empty.ct_eq(&SecretBytes::new(vec![])));
    assert!(!empty.ct_eq(&SecretBytes::new(vec![0])));

    let secret = SecretBytes::new(vec![9, 8, 7]);
    assert_eq!(secret.len(), 3);
    assert!(!secret.is_empty());
    assert_eq!(secret.expose(), &[9, 8, 7]);
    assert!(secret.ct_eq(&SecretBytes::new(vec![9, 8, 7])));
    assert!(!secret.ct_eq(&SecretBytes::new(vec![9, 8])));
    assert!(!secret.ct_eq(&SecretBytes::new(vec![9, 8, 7, 0])));
    assert!(!secret.ct_eq(&SecretBytes::new(vec![8, 8, 7])));
    assert_eq!(format!("{secret:?}"), "SecretBytes(<redacted>)");
}

#[test]
fn session_freshness_boundaries_are_exact() {
    // fresh(created, last_active, cap, idle, now)
    assert!(fresh(1_000, 1_000, 4_600, 600, 1_000));
    assert!(!fresh(1_000, 1_000, 4_600, 600, 999));
    assert!(fresh(1_000, 1_000, 4_600, 600, 1_600));
    assert!(!fresh(1_000, 1_000, 4_600, 600, 1_601));
    assert!(fresh(1_000, 4_000, 4_600, 600, 4_599));
    assert!(!fresh(1_000, 4_000, 4_600, 600, 4_600));
    // last_active before creation is never fresh.
    assert!(!fresh(1_000, 999, 4_600, 600, 1_000));
    assert!(fresh(1_000, 1_001, 4_600, 600, 1_001));
}

#[test]
fn session_lifecycle_boundaries_are_exact() {
    assert_eq!(
        Session::new("m".to_string(), 1_000, 0, 600).unwrap_err(),
        SessionError::AbsoluteCap
    );
    assert_eq!(
        Session::new("m".to_string(), 1_000, -1, 600).unwrap_err(),
        SessionError::AbsoluteCap
    );
    assert_eq!(
        Session::new("m".to_string(), 1_000, 3_600, 0).unwrap_err(),
        SessionError::AbsoluteCap
    );
    assert_eq!(
        Session::new("m".to_string(), 1_000, 3_600, -5).unwrap_err(),
        SessionError::AbsoluteCap
    );
    assert!(Session::new(String::new(), 1_000, 3_600, 600).is_err());
    // Absolute expiry overflow is refused, never wrapped.
    assert!(Session::new("m".to_string(), i64::MAX - 10, 3_600, 600).is_err());
    assert!(Session::new("m".to_string(), i64::MAX - 3_600, 3_600, 600).is_ok());

    let session = Session::new("member".to_string(), 1_000, 3_600, 600).unwrap();
    assert_eq!(session.subject(), "member");
    assert!(session.is_fresh(1_000));
    assert!(session.is_fresh(1_600));
    assert!(!session.is_fresh(1_601));
    // Exactly at the idle limit still authorizes and refreshes.
    let session = session.authorize(1_600).unwrap();
    let session = session.authorize(2_200).unwrap();
    let (expired, err) = session.authorize(2_801).unwrap_err();
    assert_eq!(err, SessionError::IdleTimeout);
    assert_eq!(expired.subject_for_audit(), "member");

    // Clock skew is its own error, checked before the cap.
    let session = Session::new("member".to_string(), 1_000, 3_600, 600).unwrap();
    let (_, err) = session.authorize(999).unwrap_err();
    assert_eq!(err, SessionError::ClockSkew);
    let session = Session::new("member".to_string(), 1_000, 3_600, 600).unwrap();
    assert!(session.authorize(1_000).is_ok());
}

fn shape(profile: SecurityProfile, bits: u8) -> FapiClientShape {
    FapiClientShape {
        profile,
        private_key_jwt: bits & 1 != 0,
        has_registered_keys: bits & 2 != 0,
        require_pkce: bits & 4 != 0,
        has_secret: bits & 8 != 0,
    }
}

#[test]
fn fapi_registration_matrix_is_exhaustive() {
    for bits in 0u8..16 {
        let standard = shape(SecurityProfile::Standard, bits);
        assert_eq!(registration_decision(&standard), FapiDecision::Ok);
        let fapi = shape(SecurityProfile::Fapi2, bits);
        // Only private_key_jwt + keys + pkce + no secret passes.
        let expected = if bits == 0b0111 {
            FapiDecision::Ok
        } else {
            FapiDecision::Refuse("invalid_request")
        };
        assert_eq!(registration_decision(&fapi), expected, "bits {bits:04b}");
        assert_eq!(registration_decision(&fapi).is_ok(), bits == 0b0111);
    }
}

#[test]
fn fapi_gates_are_exact() {
    let good = shape(SecurityProfile::Fapi2, 0b0111);
    let standard = shape(SecurityProfile::Standard, 0);
    for carrier in [
        AuthorizeCarrier::Plain,
        AuthorizeCarrier::Par,
        AuthorizeCarrier::Jar,
    ] {
        assert_eq!(
            authorize_decision(&good, carrier, true, 43),
            FapiDecision::Refuse("invalid_request")
        );
        assert_eq!(
            authorize_decision(&standard, carrier, false, 0),
            FapiDecision::Ok
        );
    }
    assert_eq!(
        authorize_decision(&good, AuthorizeCarrier::ParJar, true, 43),
        FapiDecision::Ok
    );
    assert_eq!(
        authorize_decision(&good, AuthorizeCarrier::ParJar, true, 128),
        FapiDecision::Ok
    );
    assert_eq!(
        authorize_decision(&good, AuthorizeCarrier::ParJar, true, 42),
        FapiDecision::Refuse("invalid_request")
    );
    assert_eq!(
        authorize_decision(&good, AuthorizeCarrier::ParJar, true, 129),
        FapiDecision::Refuse("invalid_request")
    );
    assert_eq!(
        authorize_decision(&good, AuthorizeCarrier::ParJar, false, 43),
        FapiDecision::Refuse("invalid_request")
    );

    assert_eq!(par_decision(&good, true), FapiDecision::Ok);
    assert_eq!(
        par_decision(&good, false),
        FapiDecision::Refuse("invalid_request")
    );
    assert_eq!(par_decision(&standard, false), FapiDecision::Ok);

    assert_eq!(token_decision(&good, true), FapiDecision::Ok);
    assert_eq!(
        token_decision(&good, false),
        FapiDecision::Refuse("invalid_dpop_proof")
    );
    assert_eq!(token_decision(&standard, false), FapiDecision::Ok);

    for grant in [Grant::AuthorizationCode, Grant::RefreshToken] {
        assert_eq!(grant_decision(&good, grant), FapiDecision::Ok);
        assert_eq!(grant_decision(&standard, grant), FapiDecision::Ok);
    }
    for grant in [Grant::DeviceCode, Grant::ClientCredentials] {
        assert_eq!(
            grant_decision(&good, grant),
            FapiDecision::Refuse("unauthorized_client")
        );
        assert_eq!(grant_decision(&standard, grant), FapiDecision::Ok);
    }

    // A broken FAPI registration refuses at every gate, exact code kept.
    let broken = shape(SecurityProfile::Fapi2, 0b1111);
    assert_eq!(
        authorize_decision(&broken, AuthorizeCarrier::ParJar, true, 43),
        FapiDecision::Refuse("invalid_request")
    );
    assert_eq!(
        par_decision(&broken, true),
        FapiDecision::Refuse("invalid_request")
    );
    assert_eq!(
        token_decision(&broken, true),
        FapiDecision::Refuse("invalid_request")
    );
}

#[test]
fn hash_kats_are_exact() {
    assert_eq!(
        hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex_encode(&sha384(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        hex_encode(&sha512(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(sha256_parts(&[b"a", b"b", b"c"]), sha256(b"abc"));
    assert_eq!(sha256_parts(&[]), sha256(b""));
    assert_eq!(sha256_parts(&[b"", b"abc", b""]), sha256(b"abc"));
    assert_ne!(sha256_parts(&[b"ab", b"c"]), sha256(b"acb"));

    // RFC 4231 test case 1 and the empty-key/empty-message vector.
    assert_eq!(
        hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hex_encode(&hmac_sha256(b"", b"")),
        "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
    );
    // Key exactly at / over the 64-byte block boundary.
    assert_ne!(hmac_sha256(&[0x0b; 64], b"x"), hmac_sha256(&[0x0b; 65], b"x"));
    assert_eq!(
        hmac_sha256(&[0x0b; 65], b"x"),
        hmac_sha256(&sha256(&[0x0b; 65]), b"x")
    );
}

#[test]
fn hkdf_rfc5869_case1_and_boundaries() {
    let ikm = [0x0bu8; 22];
    let salt = unhex("000102030405060708090a0b0c");
    let info = unhex("f0f1f2f3f4f5f6f7f8f9");
    let prk = hkdf_extract(&salt, &ikm);
    assert_eq!(
        hex_encode(prk.expose()),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let okm = hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
    assert_eq!(
        hex_encode(okm.expose()),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
    // Empty salt means HashLen zeros.
    assert_eq!(
        hkdf_extract(b"", b"ikm").expose(),
        hkdf_extract(&[0u8; 32], b"ikm").expose()
    );
    // Expand boundaries: prk length, len 0, len 255*32, len 255*32+1.
    assert!(hkdf_expand(&[0u8; 31], b"", 32).is_none());
    assert!(hkdf_expand(&[0u8; 32], b"", 0).is_none());
    assert_eq!(hkdf_expand(&[0u8; 32], b"", 1).unwrap().len(), 1);
    assert_eq!(hkdf_expand(&[0u8; 32], b"", 255 * 32).unwrap().len(), 255 * 32);
    assert!(hkdf_expand(&[0u8; 32], b"", 255 * 32 + 1).is_none());
    // Prefix property: shorter OKM is a prefix of longer OKM.
    let short = hkdf_sha256(b"ikm", b"salt", b"info", 32).unwrap();
    let long = hkdf_sha256(b"ikm", b"salt", b"info", 64).unwrap();
    assert_eq!(&long.expose()[..32], short.expose());
    assert_ne!(&long.expose()[32..], short.expose());
}

#[test]
fn base64_codecs_are_exact() {
    assert_eq!(base64url_encode(b""), "");
    assert_eq!(base64url_encode(b"f"), "Zg");
    assert_eq!(base64url_encode(b"fo"), "Zm8");
    assert_eq!(base64url_encode(b"foo"), "Zm9v");
    assert_eq!(base64url_encode(&[0xfb, 0xff, 0xfe]), "-__-");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(&[0xfb, 0xff, 0xfe]), "+//+");

    assert_eq!(base64url_decode("").unwrap(), Vec::<u8>::new());
    assert_eq!(base64url_decode("Zg").unwrap(), b"f");
    assert_eq!(base64url_decode("Zm8").unwrap(), b"fo");
    assert_eq!(base64url_decode("Zm9v").unwrap(), b"foo");
    assert_eq!(base64url_decode("-__-").unwrap(), vec![0xfb, 0xff, 0xfe]);
    // Length % 4 == 1 is impossible in canonical base64.
    assert_eq!(base64url_decode("Z"), None);
    assert_eq!(base64url_decode("Zm9vY"), None);
    // Padding, standard alphabet and whitespace are refused.
    assert_eq!(base64url_decode("Zg=="), None);
    assert_eq!(base64url_decode("+//+"), None);
    assert_eq!(base64url_decode("Zm9v YmFy"), None);
    // Non-canonical trailing bits are refused (short final group).
    assert_eq!(base64url_decode("Zh"), None);
    assert_eq!(base64url_decode("Zm9"), None);
    assert_eq!(base64url_decode("Zm8").unwrap(), b"fo");
    // Round-trip every length 0..=64 with a deterministic pattern.
    for len in 0..=64usize {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + len * 11) as u8).collect();
        assert_eq!(base64url_decode(&base64url_encode(&data)).unwrap(), data);
    }
    assert_eq!(hex_encode(&[0x00, 0x0f, 0x10, 0xff]), "000f10ff");
    assert_eq!(hex_encode(&[]), "");
}

#[test]
fn hmac_block_boundary_key_is_not_prehashed() {
    // A key of exactly 64 bytes is used as-is (RFC 2104: only keys
    // LONGER than the block are hashed first).
    assert_eq!(
        hex_encode(&hmac_sha256(&[0x0b; 64], b"x")),
        "5d377530059731d6804d2aa2a245f5b2620bb55d4fa118d5d8ea1919b23b4ba2"
    );
    assert_ne!(
        hmac_sha256(&[0x0b; 64], b"x"),
        hmac_sha256(&sha256(&[0x0b; 64]), b"x")
    );
}
