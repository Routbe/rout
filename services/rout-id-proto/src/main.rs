//! rout-id-proto CLI: a skeleton driver, not a server.
//!
//!   rout-id-proto self-check
//!       Runs the broker happy path plus the core negative paths
//!       against the test-only crypto provider and prints one line
//!       per check. Exit 0 only if every check behaves.
//!   rout-id-proto render <webauthn|fedcm|digital|admin>
//!       Prints the server-rendered template (and its CSP to
//!       stderr) so the minimal-JS pages can be eyeballed.
//!   rout-id-proto sandbox
//!       Prints the validated systemd sandbox fragment.
//!
//! There is deliberately no `serve` command: no socket is opened
//! anywhere in this crate.

#![forbid(unsafe_code)]

use rout_id_proto::sandbox::SandboxProfile;
use rout_id_proto::templates;
use rout_id_proto::{
    AdminAction, AdminEnvelope, AuthError, Broker, IssueCapabilityRequest, TestOnlyCryptoProvider,
};
use std::process::ExitCode;

const NONCE: &str = "c2VsZi1jaGVjay1ub25jZQ";
const NOW: i64 = 1_700_000_000;

fn check(name: &str, condition: bool, failures: &mut u32) {
    if condition {
        println!("ok   {name}");
    } else {
        println!("FAIL {name}");
        *failures += 1;
    }
}

fn self_check() -> ExitCode {
    let mut failures = 0u32;
    let mut broker = Broker::new(TestOnlyCryptoProvider::new());
    broker.crypto_mut().register_totp("subject-1", "123456");

    // Passkey happy path.
    let ceremony = broker
        .begin_passkey_login("rout.be", "subject-1", NOW)
        .expect("begin passkey");
    let assertion = TestOnlyCryptoProvider::make_assertion("subject-1", &ceremony.challenge);
    let grant = broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "idem-1", NOW + 10);
    check(
        "passkey login grants a session",
        grant.is_granted(),
        &mut failures,
    );

    // Replay of the consumed ceremony is refused; idempotent replay
    // of the same finish returns the same grant.
    let replay = broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "idem-2", NOW + 11);
    check(
        "consumed ceremony replay refused",
        replay.error == AuthError::Replay,
        &mut failures,
    );
    let idempotent =
        broker.finish_passkey_login(&ceremony.ceremony_id, &assertion, "idem-1", NOW + 11);
    check(
        "idempotent finish returns same grant",
        idempotent.session_token == grant.session_token && idempotent.is_granted(),
        &mut failures,
    );

    // Wrong rpId never starts a ceremony.
    check(
        "wrong rp_id refused",
        broker
            .begin_passkey_login("evil.example", "subject-1", NOW)
            .is_err(),
        &mut failures,
    );

    // TOTP lockout: five failures lock, correct code then denied.
    for _ in 0..5 {
        broker.verify_totp("subject-2", "000000", "idem-t", NOW);
    }
    broker.crypto_mut().register_totp("subject-2", "654321");
    let locked = broker.verify_totp("subject-2", "654321", "idem-t2", NOW + 1);
    check(
        "correct TOTP during lockout denied",
        locked.error == AuthError::RateLimited,
        &mut failures,
    );

    // Capability issuance is audience-bound.
    let capability = broker.issue_capability(
        &IssueCapabilityRequest {
            session_token: grant.session_token.clone(),
            audience: "rout-web".into(),
            scopes: vec!["profile:read".into()],
        },
        NOW + 20,
    );
    check(
        "capability issued for known audience",
        capability.error == AuthError::Unspecified && !capability.token.is_empty(),
        &mut failures,
    );
    let bad_audience = broker.issue_capability(
        &IssueCapabilityRequest {
            session_token: grant.session_token.clone(),
            audience: "evil.example".into(),
            scopes: vec!["profile:read".into()],
        },
        NOW + 20,
    );
    check(
        "capability refused for unknown audience",
        bad_audience.error == AuthError::InvalidProof,
        &mut failures,
    );

    // Revoke is effective immediately.
    check(
        "revoke reports true once",
        broker.revoke_session(&grant.session_token),
        &mut failures,
    );
    let after_revoke = broker.issue_capability(
        &IssueCapabilityRequest {
            session_token: grant.session_token.clone(),
            audience: "rout-web".into(),
            scopes: vec!["profile:read".into()],
        },
        NOW + 21,
    );
    check(
        "revoked session cannot mint capabilities",
        after_revoke.error == AuthError::InvalidProof,
        &mut failures,
    );

    // Sandbox profile validates and renders.
    let profile = SandboxProfile::rout_id_default();
    check(
        "sandbox profile validates and renders",
        profile.render_systemd_fragment().is_ok(),
        &mut failures,
    );

    if failures == 0 {
        println!("rout-id-proto self-check: all checks ok (test crypto only, no server)");
        ExitCode::SUCCESS
    } else {
        println!("rout-id-proto self-check: {failures} check(s) failed");
        ExitCode::FAILURE
    }
}

fn render(kind: &str) -> ExitCode {
    let html = match kind {
        "webauthn" => templates::render_webauthn_login("ceremony-1", "Y2hhbGxlbmdl", NONCE),
        "fedcm" => templates::render_fedcm_login("ceremony-1", "Y2hhbGxlbmdl", NONCE),
        "digital" => templates::render_digital_credentials("ceremony-1", "Y2hhbGxlbmdl", NONCE),
        "admin" => {
            let envelope = AdminEnvelope {
                actor_subject_id: "admin-1".into(),
                action: AdminAction::BlockUser,
                target_id: "subject-9".into(),
                target_state_version: 3,
                nonce: vec![7u8; 32],
                issued_at_unix: NOW,
                expires_at_unix: NOW + 120,
                canonical_text: "Block subject-9 at version 3".into(),
                key_id: "yubikey-1".into(),
            };
            templates::render_admin_confirmation(
                &envelope,
                "envelope-1",
                "ZGlnZXN0",
                NOW + 10,
                NONCE,
            )
        }
        other => {
            eprintln!("unknown template {other}: use webauthn, fedcm, digital or admin");
            return ExitCode::from(2);
        }
    };
    match html {
        Ok(html) => {
            if let Ok(csp) = templates::content_security_policy(NONCE) {
                eprintln!("Content-Security-Policy: {csp}");
            }
            print!("{html}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("render refused: {error:?}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("self-check") => self_check(),
        Some("render") => match args.get(1) {
            Some(kind) => render(kind),
            None => {
                eprintln!("usage: rout-id-proto render <webauthn|fedcm|digital|admin>");
                ExitCode::from(2)
            }
        },
        Some("sandbox") => match SandboxProfile::rout_id_default().render_systemd_fragment() {
            Ok(fragment) => {
                print!("{fragment}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("sandbox profile invalid: {error:?}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: rout-id-proto <self-check|render <kind>|sandbox>");
            ExitCode::from(2)
        }
    }
}
