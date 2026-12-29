//! End-to-end: SMTP session -> firewall decision -> synchronous
//! zero-disk proxy -> DKIM dual-sign + ARC seal on the accepted
//! message -> reverse-alias reply path -> tombstone non-recycling.
//! The upstream here is a scripted test double, named as such; every
//! other component is the real library code.

#![allow(clippy::unwrap_used, clippy::panic)]

use rout_mail_engine::alias::{mint_reverse, open_reverse, rewrite_for_alias, AliasKeys};
use rout_mail_engine::dkim::{arc_seal, arc_verify, dual_sign, verify};
use rout_mail_engine::firewall::{
    AliasPolicy, AuthResult, Decision, Mode, PinEntry, SenderFacts, TagEntry, TagRule, Tier,
    TokenBucket,
};
use rout_mail_engine::mime::Message;
use rout_mail_engine::smtp::{
    Envelope, Event, PolicyDecision, ProxyCore, SmtpSession, Upstream, UpstreamReply,
};
use rout_mail_engine::worm::{TombstoneLog, TombstoneReason};

struct ScriptedUpstream {
    code: u16,
    delivered: Vec<Vec<u8>>,
}

impl Upstream for ScriptedUpstream {
    fn deliver(&mut self, _e: &Envelope, data: &[u8]) -> UpstreamReply {
        self.delivered.push(data.to_vec());
        UpstreamReply { code: self.code }
    }
}

fn facts() -> SenderFacts {
    SenderFacts {
        mail_from: "alice@sender.example".into(),
        header_from_domain: "sender.example".into(),
        spf: AuthResult::Pass,
        dkim: AuthResult::Pass,
        dmarc: AuthResult::Pass,
        dmarc_aligned_domain: Some("sender.example".into()),
    }
}

#[test]
fn full_inbound_and_reply_path() {
    // Firewall: default-deny, sender.example pinned, +leaked killed.
    let policy = AliasPolicy {
        base_local: "alias1".into(),
        domain: "routmail.eu".into(),
        mode: Mode::DefaultDeny,
        tier: Tier::T3Dmarc,
        tags: vec![TagEntry {
            tag: "leaked".into(),
            rule: TagRule::Kill,
            expires_at: None,
        }],
        pins: vec![PinEntry {
            domain: "sender.example".into(),
            expires_at: None,
        }],
        overrides: vec![],
        expires_at: None,
    };
    let mut bucket = TokenBucket::per_hour(500, 1000);

    // SMTP transcript in, message out.
    let mut session = SmtpSession::new(1 << 20);
    let transcript = b"EHLO mail.sender.example\r\nMAIL FROM:<alice@sender.example>\r\nRCPT TO:<alias1@routmail.eu>\r\nDATA\r\nFrom: Alice <alice@sender.example>\r\nTo: alias1@routmail.eu\r\nSubject: hello\r\nDate: Tue, 29 Dec 2026 01:00:00 +0100\r\nMessage-ID: <m1@sender.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\nReceived: from mail.sender.example\r\n\r\nbody text\r\n.\r\n";
    let events = session.feed(transcript);
    let (envelope, mut data) = match events.into_iter().last().unwrap() {
        Event::Message { envelope, data } => (envelope, data),
        other => panic!("expected message, got {other:?}"),
    };

    // Firewall allows via pin + DMARC; proxy delivers synchronously.
    let decision = policy.decide("alias1", &facts(), &mut bucket, 1000);
    assert_eq!(decision, Decision::Allow);
    let mut proxy = ProxyCore {
        upstream: ScriptedUpstream {
            code: 250,
            delivered: Vec::new(),
        },
    };
    let reply = proxy.handle(&envelope, &mut data, |_| PolicyDecision::Accept);
    assert_eq!(reply.code, 250);
    assert!(data.is_empty(), "RAM buffer must be wiped after proxy");
    let delivered = proxy.upstream.delivered[0].clone();
    let _ = session.complete_data(reply);

    // Dual DKIM + ARC over the delivered bytes.
    let msg = Message::parse(&delivered).unwrap();
    let rsa =
        rsa::PrivateKey::new(&mut rsa::rand_core::UnwrapErr(getrandom::SysRng), 2048).unwrap();
    let ed = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let (rsa_sig, ed_sig) = dual_sign(&msg, "routmail.eu", "s1", &rsa, &ed).unwrap();
    verify(&msg, &rsa_sig, Some(&rsa.to_public_key()), None).unwrap();
    verify(&msg, &ed_sig, None, Some(&ed.verifying_key())).unwrap();
    let arc = arc_seal(
        &msg,
        "routmail.eu",
        "arc1",
        "mx.routmail.eu; dmarc=pass header.from=sender.example",
        &[],
        "none",
        &ed,
    )
    .unwrap();
    arc_verify(&msg, &[arc], &[ed.verifying_key()]).unwrap();

    // Reverse alias for the owner's reply; origin headers stripped,
    // thread ID mapped deterministically.
    let keys = AliasKeys {
        aead_key: [31u8; 32],
        hmac_key: [32u8; 32],
    };
    let reverse = mint_reverse(
        &keys,
        42,
        "alice@sender.example",
        "owner@routmail.eu",
        3,
        [1u8; 12],
    )
    .unwrap();
    let rewritten = rewrite_for_alias(&keys, 42, 3, &msg, &reverse, "owner@routmail.eu");
    let text = String::from_utf8(rewritten.serialise()).unwrap();
    assert!(!text.contains("Received:"));
    assert!(text.contains(&format!("From: {reverse}")));
    let token = open_reverse(
        &keys,
        &reverse,
        "owner@routmail.eu",
        "owner@routmail.eu",
        &facts(),
        3,
    )
    .unwrap();
    assert_eq!(token.sender, "alice@sender.example");

    // Killed tag and tombstone: the alias can die and never recycle.
    assert!(matches!(
        policy.decide("alias1+leaked", &facts(), &mut bucket, 1000),
        Decision::Deny(_)
    ));
    let mut worm = TombstoneLog::new();
    worm.append("alias1@routmail.eu", TombstoneReason::OwnerDeleted, 2000)
        .unwrap();
    assert!(worm.assert_mintable("alias1@routmail.eu").is_err());
    let (rebuilt, dropped) = TombstoneLog::rebuild(&worm.journal_bytes()).unwrap();
    assert_eq!(dropped, 0);
    assert!(rebuilt.is_tombstoned("alias1@routmail.eu"));
}

// rsa/ed25519/getrandom are library dependencies; re-export check so
// this test fails loudly if the public surface loses them.
#[allow(dead_code)]
fn _deps_present() {
    let _ = std::any::type_name::<rsa::PrivateKey>();
}
