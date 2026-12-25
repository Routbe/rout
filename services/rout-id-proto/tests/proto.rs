//! rout-id-proto tests: contract drift pin, wire codec negatives,
//! broker negatives, template escaping/CSP, sandbox validation.

use rout_id_proto::sandbox::{LandlockRule, SandboxProfile};
use rout_id_proto::sha256::{hex, sha256};
use rout_id_proto::templates;
use rout_id_proto::{
    AdminAction, AdminEnvelope, AuthError, Broker, Capability, CeremonyChallenge,
    IssueCapabilityRequest, SessionGrant, TestOnlyCryptoProvider,
};

const NOW: i64 = 1_700_000_000;
const NONCE: &str = "dGVzdC1ub25jZS0xMjM0";

#[test]
fn sha256_known_vectors() {
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn contract_field_numbers_match_rust_codec() {
    // The .proto copies are the Track E draft contract. If either
    // side changes a field number without the other, this fails.
    let rout_id = include_str!("../contracts/rout-id/v1/rout_id.proto");
    for expected in [
        "package rout.id.v1;",
        "bytes challenge = 1",
        "int64 expires_at_unix = 2",
        "string ceremony_id = 3",
        "string rp_id = 1",
        "bytes assertion = 2",
        "string idempotency_key = 3",
        "string subject_id = 1",
        "bytes session_token = 2",
        "AuthError error = 4",
        "string audience = 2",
        "repeated string scopes = 3",
        "string action_label = 2",
        "bytes token = 1",
        "AUTH_ERROR_RATE_LIMITED = 1",
        "AUTH_ERROR_REPLAY = 4",
        "AUTH_ERROR_DISABLED = 6",
    ] {
        assert!(
            rout_id.contains(expected),
            "rout_id.proto missing: {expected}"
        );
    }
    let admin = include_str!("../contracts/rout-id/v1/admin_envelope.proto");
    for expected in [
        "package rout.admin.v1;",
        "string actor_subject_id = 1",
        "AdminAction action = 2",
        "string target_id = 3",
        "uint64 target_state_version = 4",
        "bytes nonce = 5",
        "int64 issued_at_unix = 6",
        "int64 expires_at_unix = 7",
        "string canonical_text = 8",
        "string key_id = 9",
        "ADMIN_ACTION_BLOCK_USER = 1",
        "ADMIN_ACTION_RELEASE_DEPLOY = 4",
    ] {
        assert!(
            admin.contains(expected),
            "admin_envelope.proto missing: {expected}"
        );
    }
}

#[test]
fn wire_roundtrips() {
    let challenge = CeremonyChallenge {
        challenge: vec![1u8; 32],
        expires_at_unix: NOW + 300,
        ceremony_id: "ceremony-1".into(),
    };
    assert_eq!(
        CeremonyChallenge::decode(&challenge.encode()).unwrap(),
        challenge
    );
    let grant = SessionGrant {
        subject_id: "subject-1".into(),
        session_token: vec![2u8; 32],
        expires_at_unix: NOW + 1000,
        error: AuthError::Unspecified,
    };
    assert_eq!(SessionGrant::decode(&grant.encode()).unwrap(), grant);
    let capability = Capability {
        token: vec![3u8; 32],
        expires_at_unix: NOW + 300,
        error: AuthError::StepUpRequired,
    };
    assert_eq!(
        Capability::decode(&capability.encode()).unwrap(),
        capability
    );
    let envelope = sample_envelope();
    assert_eq!(AdminEnvelope::decode(&envelope.encode()).unwrap(), envelope);
}

#[test]
fn wire_negatives_fail_closed() {
    let challenge = CeremonyChallenge {
        challenge: vec![1u8; 32],
        expires_at_unix: NOW + 300,
        ceremony_id: "ceremony-1".into(),
    };
    let encoded = challenge.encode();

    // Unknown field number 99 (length-delimited, empty).
    let mut unknown = encoded.clone();
    unknown.extend_from_slice(&[0x9a, 0x06, 0x00]);
    assert!(CeremonyChallenge::decode(&unknown).is_err());

    // Duplicate singular field.
    let mut duplicate = encoded.clone();
    duplicate.extend_from_slice(&encoded[..34]);
    assert!(CeremonyChallenge::decode(&duplicate).is_err());

    // Truncated message.
    assert!(CeremonyChallenge::decode(&encoded[..encoded.len() - 1]).is_err());
    assert!(CeremonyChallenge::decode(&[]).is_err());

    // Wrong wire type: field 1 as varint instead of bytes.
    assert!(CeremonyChallenge::decode(&[0x08, 0x01]).is_err());

    // Field number zero and unsupported wire types.
    assert!(CeremonyChallenge::decode(&[0x00]).is_err());
    assert!(CeremonyChallenge::decode(&[0x0d, 0, 0, 0, 0]).is_err());

    // Oversized message.
    let oversized = vec![0u8; rout_id_proto::MAX_MESSAGE_LEN + 1];
    assert!(CeremonyChallenge::decode(&oversized).is_err());

    // Unknown AuthError enum value 99 in SessionGrant field 4.
    assert!(SessionGrant::decode(&[0x20, 99]).is_err());
    // Unknown AdminAction enum value.
    let mut envelope = sample_envelope().encode();
    // Field 2 varint sits after actor_subject_id; rebuild manually:
    // actor="a" (0a 01 61), action=99 (10 63), rest must not matter
    // because the enum check fires during decode.
    envelope.clear();
    envelope.extend_from_slice(&[0x0a, 0x01, b'a', 0x10, 99]);
    assert!(AdminEnvelope::decode(&envelope).is_err());

    // Invalid UTF-8 in a string field.
    assert!(CeremonyChallenge::decode(&[0x1a, 0x01, 0xff]).is_err());
}

fn sample_envelope() -> AdminEnvelope {
    AdminEnvelope {
        actor_subject_id: "admin-1".into(),
        action: AdminAction::BlockUser,
        target_id: "subject-9".into(),
        target_state_version: 3,
        nonce: vec![7u8; 32],
        issued_at_unix: NOW,
        expires_at_unix: NOW + 120,
        canonical_text: "Block subject-9 at version 3".into(),
        key_id: "yubikey-1".into(),
    }
}

#[test]
fn broker_passkey_negatives() {
    let mut broker = Broker::new(TestOnlyCryptoProvider::new());

    // Expired ceremony.
    let ceremony = broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .unwrap();
    let assertion = TestOnlyCryptoProvider::make_assertion("subject-1", &ceremony.challenge);
    let expired =
        broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "idem-exp", NOW + 301);
    assert_eq!(expired.error, AuthError::Expired);

    // Wrong assertion consumes the ceremony: no second guess.
    let ceremony = broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .unwrap();
    let wrong =
        broker.finish_passkey_login(&ceremony.ceremony_id, &[0u8; 32], "idem-wrong", NOW + 1);
    assert_eq!(wrong.error, AuthError::InvalidProof);
    let assertion = TestOnlyCryptoProvider::make_assertion("subject-1", &ceremony.challenge);
    let second_guess =
        broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "idem-wrong-2", NOW + 2);
    assert_eq!(second_guess.error, AuthError::Replay);

    // Oversized assertion and empty idempotency key refused upfront.
    let ceremony = broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .unwrap();
    let oversized = broker.finish_passkey_login(
        &ceremony.ceremony_id,
        &vec![0u8; rout_id_proto::MAX_ASSERTION_LEN + 1],
        "idem-big",
        NOW + 1,
    );
    assert_eq!(oversized.error, AuthError::InvalidProof);
    let no_key = broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "", NOW + 1);
    assert_eq!(no_key.error, AuthError::InvalidProof);

    // Same idempotency key, different payload: refused, not guessed.
    let ceremony = broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .unwrap();
    let assertion = TestOnlyCryptoProvider::make_assertion("subject-1", &ceremony.challenge);
    let grant = broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "idem-x", NOW + 1);
    assert!(grant.is_granted());
    let ceremony2 = broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .unwrap();
    let assertion2 = TestOnlyCryptoProvider::make_assertion("subject-1", &ceremony2.challenge);
    let conflict =
        broker.finish_passkey_login(&ceremony2.ceremony_id, &assertion2, "idem-x", NOW + 2);
    assert_eq!(conflict.error, AuthError::InvalidProof);
}

#[test]
fn broker_email_code_attempt_cap() {
    let mut broker = Broker::new(TestOnlyCryptoProvider::new());
    let ceremony = broker.begin_email_code("subject-1", "123456", NOW).unwrap();
    for i in 0..5 {
        let denied = broker.finish_email_code(
            &ceremony.ceremony_id,
            "000000",
            &format!("idem-mail-{i}"),
            NOW + 1,
        );
        assert_eq!(denied.error, AuthError::InvalidProof);
    }
    // Sixth attempt is rate-limited even with the correct code.
    let capped = broker.finish_email_code(&ceremony.ceremony_id, "123456", "idem-mail-6", NOW + 2);
    assert_eq!(capped.error, AuthError::RateLimited);

    // Fresh ceremony, correct code grants.
    let ceremony = broker.begin_email_code("subject-1", "123456", NOW).unwrap();
    let grant = broker.finish_email_code(&ceremony.ceremony_id, "123456", "idem-ok", NOW + 1);
    assert!(grant.is_granted());
}

#[test]
fn broker_step_up_binds_action_label() {
    let mut broker = Broker::new(TestOnlyCryptoProvider::new());
    broker.crypto_mut().register_totp("subject-1", "123456");
    let grant = broker.verify_totp("subject-1", "123456", "idem-totp", NOW);
    assert!(grant.is_granted());

    let challenge = [9u8; 32];
    // Assertion bound to "Block subject-9" must not authorize
    // "Rotate secret": the broker verifies over the bound digest.
    let mut bound = challenge.to_vec();
    bound.extend_from_slice(b"Block subject-9");
    let bound_digest = sha256(&bound);
    let assertion = TestOnlyCryptoProvider::make_assertion("subject-1", &bound_digest);
    let ok = broker.step_up(
        &grant.session_token,
        "Block subject-9",
        &challenge,
        &assertion,
        NOW + 1,
    );
    assert_eq!(ok.error, AuthError::Unspecified);
    let replayed_for_other_action = broker.step_up(
        &grant.session_token,
        "Rotate secret",
        &challenge,
        &assertion,
        NOW + 1,
    );
    assert_eq!(replayed_for_other_action.error, AuthError::StepUpRequired);
    // Empty action label never steps up.
    let empty = broker.step_up(&grant.session_token, "", &challenge, &assertion, NOW + 1);
    assert_eq!(empty.error, AuthError::StepUpRequired);
}

#[test]
fn broker_admin_envelope_negatives() {
    let mut broker = Broker::new(TestOnlyCryptoProvider::new());
    let envelope = sample_envelope();
    let signature =
        TestOnlyCryptoProvider::make_admin_signature("yubikey-1", &envelope.signing_digest());
    broker
        .verify_admin_envelope(&envelope, &signature, NOW + 10)
        .unwrap();
    // Nonce replay refused even with a valid signature.
    assert_eq!(
        broker.verify_admin_envelope(&envelope, &signature, NOW + 11),
        Err(AuthError::Replay)
    );

    // Tampered canonical text invalidates the signature.
    let mut tampered = sample_envelope();
    tampered.nonce = vec![8u8; 32];
    tampered.canonical_text = "Block subject-9 at version 3 (and delete logs)".into();
    assert_eq!(
        broker.verify_admin_envelope(&tampered, &signature, NOW + 10),
        Err(AuthError::InvalidProof)
    );

    // Expired envelope and over-long window refused.
    let mut expired = sample_envelope();
    expired.nonce = vec![9u8; 32];
    assert_eq!(
        broker.verify_admin_envelope(&expired, &signature, NOW + 121),
        Err(AuthError::Expired)
    );
    let mut long_window = sample_envelope();
    long_window.nonce = vec![10u8; 32];
    long_window.expires_at_unix = NOW + 3600;
    assert_eq!(
        broker.verify_admin_envelope(&long_window, &signature, NOW + 10),
        Err(AuthError::InvalidProof)
    );

    // Unspecified action never authorizes.
    let mut unspecified = sample_envelope();
    unspecified.nonce = vec![11u8; 32];
    unspecified.action = AdminAction::Unspecified;
    assert_eq!(
        broker.verify_admin_envelope(&unspecified, &signature, NOW + 10),
        Err(AuthError::InvalidProof)
    );
}

#[test]
fn provider_failure_fails_closed() {
    let mut provider = TestOnlyCryptoProvider::new();
    provider.fail_random = true;
    let mut broker = Broker::new(provider);
    assert!(broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .is_err());

    let mut provider = TestOnlyCryptoProvider::new();
    provider.fail_verify = true;
    let mut broker = Broker::new(provider);
    let ceremony = broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .unwrap();
    let assertion = TestOnlyCryptoProvider::make_assertion("subject-1", &ceremony.challenge);
    let grant = broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "idem-f", NOW + 1);
    assert_eq!(grant.error, AuthError::InvalidProof);
    assert!(!grant.is_granted());
}

#[test]
fn capability_validation_negatives() {
    let mut broker = Broker::new(TestOnlyCryptoProvider::new());
    broker.crypto_mut().register_totp("subject-1", "123456");
    let grant = broker.verify_totp("subject-1", "123456", "idem-cap", NOW);
    for request in [
        IssueCapabilityRequest {
            session_token: grant.session_token.clone(),
            audience: "rout-web".into(),
            scopes: vec!["root:all".into()],
        },
        IssueCapabilityRequest {
            session_token: grant.session_token.clone(),
            audience: "rout-web".into(),
            scopes: vec![],
        },
        IssueCapabilityRequest {
            session_token: vec![0u8; 32],
            audience: "rout-web".into(),
            scopes: vec!["profile:read".into()],
        },
    ] {
        assert_eq!(
            broker.issue_capability(&request, NOW + 1).error,
            AuthError::InvalidProof
        );
    }
    // Wire decode of a capability request with an unknown field.
    assert!(IssueCapabilityRequest::decode(&[0x9a, 0x06, 0x00]).is_err());
}

#[test]
fn templates_escape_and_csp_is_strict() {
    let payload = "\"><script>alert(1)</script>";
    let html = templates::render_webauthn_login(payload, payload, NONCE).unwrap();
    assert!(
        !html.contains("<script>alert(1)"),
        "XSS payload must be escaped"
    );
    assert!(html.contains("&lt;script&gt;"));
    assert!(html.contains("navigator.credentials.get"));
    assert!(html.contains("<noscript>"));

    let csp = templates::content_security_policy(NONCE).unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains(&format!("script-src 'nonce-{NONCE}'")));
    assert!(!csp.contains("unsafe-inline"));
    assert!(!csp.contains("unsafe-eval"));
    // A nonce that could break out of the header/attribute is refused.
    assert!(templates::content_security_policy("bad\"; script-src *").is_err());
    assert!(templates::render_webauthn_login("c", "x", "short").is_err());

    for script in [
        templates::WEBAUTHN_JS,
        templates::FEDCM_JS,
        templates::DIGITAL_CREDENTIALS_JS,
        templates::ADMIN_CONFIRM_JS,
    ] {
        assert!(!script.contains("innerHTML"), "no innerHTML in ceremony JS");
        assert!(!script.contains("eval("), "no eval in ceremony JS");
        assert!(!script.contains("document.write"));
        assert!(!script.contains("</script"));
        assert!(
            !script.contains("http://"),
            "no plaintext/third-party loads"
        );
    }
    assert!(templates::FEDCM_JS.contains("IdentityCredential"));
    assert!(templates::DIGITAL_CREDENTIALS_JS.contains("DigitalCredential"));
}

#[test]
fn admin_template_refuses_expired_and_escapes() {
    let mut envelope = sample_envelope();
    envelope.canonical_text = "Block <b>subject-9</b>".into();
    let html =
        templates::render_admin_confirmation(&envelope, "env-1", "ZGlnZXN0", NOW + 10, NONCE)
            .unwrap();
    assert!(html.contains("Block &lt;b&gt;subject-9&lt;/b&gt;"));
    assert!(html.contains("Target state version"));
    assert!(
        templates::render_admin_confirmation(&envelope, "env-1", "ZGlnZXN0", NOW + 121, NONCE)
            .is_err(),
        "expired envelope must not render a confirmation page"
    );
}

#[test]
fn sandbox_profile_validation_negatives() {
    let profile = SandboxProfile::rout_id_default();
    profile.validate().unwrap();
    let fragment = profile.render_systemd_fragment().unwrap();
    assert!(fragment.contains("NoNewPrivileges=yes"));
    assert!(fragment.contains("ProtectSystem=strict"));
    assert!(fragment.contains("SystemCallFilter="));
    assert!(!fragment.contains("execve"));

    // Writable /etc is refused.
    let mut bad = SandboxProfile::rout_id_default();
    bad.landlock.push(LandlockRule {
        path: "/etc".into(),
        writable: true,
        executable: false,
    });
    assert!(bad.validate().is_err());
    assert!(bad.render_systemd_fragment().is_err());

    // Writable + executable is refused.
    let mut bad = SandboxProfile::rout_id_default();
    bad.landlock.push(LandlockRule {
        path: "/var/lib/rout-id/plugins".into(),
        writable: true,
        executable: true,
    });
    assert!(bad.validate().is_err());

    // Dangerous syscall in the allowlist is refused.
    let mut bad = SandboxProfile::rout_id_default();
    bad.seccomp_allow.push("execve".into());
    assert!(bad.validate().is_err());

    // Empty allowlist and weakened systemd flags are refused.
    let mut bad = SandboxProfile::rout_id_default();
    bad.seccomp_allow.clear();
    assert!(bad.validate().is_err());
    let mut bad = SandboxProfile::rout_id_default();
    bad.no_new_privileges = false;
    assert!(bad.validate().is_err());
}
