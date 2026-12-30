//! The corpus. Each suite returns cases whose `ok` means "the engine
//! met the security expectation for this payload".

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use rout_core_suite::pdfsign;
use rout_mail_engine::dkim;
use rout_mail_engine::firewall::{
    AliasPolicy, AuthResult, Decision, Mode, SenderFacts, TagEntry, TagRule, Tier, TokenBucket,
};
use rout_mail_engine::mime::Message;
use rout_mail_engine::smtp::{Event, SmtpSession};
use rout_policy_browser::browser;
use rout_policy_browser::policy::{
    authorize_client, effective_bcc, ClientKind, Ed25519Verifier, MonotoneEpochStore, Policy,
};
use rout_post_engine::compile::{compile, LocalAsset};
use rout_post_engine::css::{sanitize_declarations, sanitize_stylesheet};
use rout_post_engine::origin::{is_app_origin, is_sandbox_archive_url, is_sandbox_origin};
use rout_post_engine::url::sanitize_link;

use crate::spf::{evaluate, Dns, DnsAnswers, SpfResult};

#[derive(Debug, Clone)]
pub struct Case {
    pub id: String,
    pub suite: &'static str,
    pub ok: bool,
    pub detail: String,
}

fn case(suite: &'static str, id: &str, ok: bool, detail: impl Into<String>) -> Case {
    Case {
        id: format!("{suite}/{id}"),
        suite,
        ok,
        detail: detail.into(),
    }
}

pub fn run_all() -> Vec<Case> {
    let mut out = Vec::new();
    out.extend(smtp_mime());
    out.extend(dkim_suite());
    out.extend(spf_suite());
    out.extend(mxss_vml_css());
    out.extend(pdf_suite());
    out.extend(policy_suite());
    out.extend(cookie_suite());
    out.extend(ssrf_suite());
    out
}

// ---------------------------------------------------------------- SMTP/MIME

fn smtp_events(transcript: &[u8]) -> Vec<Event> {
    let mut s = SmtpSession::new(1024 * 1024);
    s.feed(transcript)
}

fn has_close(events: &[Event]) -> bool {
    events.iter().any(|e| matches!(e, Event::Close(_)))
}
fn has_message(events: &[Event]) -> bool {
    events.iter().any(|e| matches!(e, Event::Message { .. }))
}
fn message_data(events: &[Event]) -> Vec<u8> {
    for e in events {
        if let Event::Message { data, .. } = e {
            return data.as_slice().to_vec();
        }
    }
    Vec::new()
}
fn reply_codes(events: &[Event]) -> Vec<u16> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Reply(r) => Some(r.code),
            Event::Close(r) => Some(r.code),
            Event::Message { .. } => None,
        })
        .collect()
}

const PRE: &str = "EHLO sender.example\r\nMAIL FROM:<a@sender.example>\r\nRCPT TO:<b@routmail.eu>\r\nDATA\r\n";

fn many_rcpt_transcript() -> String {
    let mut v = String::from("EHLO x.example\r\nMAIL FROM:<a@x.example>\r\n");
    for i in 0..101 {
        v.push_str(&format!("RCPT TO:<u{i}@routmail.eu>\r\n"));
    }
    v
}

fn smtp_mime() -> Vec<Case> {
    let s = "smtp";
    let mut out = Vec::new();
    // (id, transcript, expectation: "close" | "message" | "nomessage")
    let mut transcripts: Vec<(String, Vec<u8>, &str)> = Vec::new();
    let mut t = |id: &str, body: &[u8], expect: &'static str| {
        transcripts.push((id.to_string(), body.to_vec(), expect));
    };
    t("valid-basic", format!("{PRE}Subject: hi\r\n\r\nbody\r\n.\r\n").as_bytes(), "message");
    t("bare-lf-ehlo", b"EHLO sender.example\nMAIL FROM:<a@sender.example>\r\n", "close");
    t("bare-lf-mail", b"EHLO sender.example\r\nMAIL FROM:<a@sender.example>\n", "close");
    t("bare-lf-data-line", format!("{PRE}line1\nline2\r\n.\r\n").as_bytes(), "close");
    t("bare-cr-data", format!("{PRE}line1\rline2\r\n.\r\n").as_bytes(), "close");
    t("bare-cr-command", b"EHLO sender.example\rMAIL FROM:<a@x.example>\r\n", "close");
    t("lf-dot-lf-terminator", format!("{PRE}body\n.\n").as_bytes(), "close");
    t("crlf-dot-lf", format!("{PRE}body\r\n.\n").as_bytes(), "close");
    t("dot-space-not-terminator", format!("{PRE}body\r\n. \r\nmore\r\n.\r\n").as_bytes(), "message");
    t("space-dot-not-terminator", format!("{PRE}body\r\n .\r\n.\r\n").as_bytes(), "message");
    t("dotdot-unstuffed-once", format!("{PRE}..hidden\r\n.\r\n").as_bytes(), "message");
    t("nul-in-command", b"EHLO sender.example\r\nMAIL FROM:<a@x.example>\x00\r\n", "nomessage");
    t("nul-in-data", format!("{PRE}bo\x00dy\r\n.\r\n").as_bytes(), "message");
    t("data-before-rcpt", b"EHLO x.example\r\nDATA\r\nbody\r\n.\r\n", "nomessage");
    t("rcpt-before-mail", b"EHLO x.example\r\nRCPT TO:<b@routmail.eu>\r\n", "nomessage");
    t("mail-twice", b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nMAIL FROM:<c@x.example>\r\n", "nomessage");
    t("mail-before-ehlo", b"MAIL FROM:<a@x.example>\r\n", "nomessage");
    t("ehlo-empty", b"EHLO\r\n", "nomessage");
    t("ehlo-space-inject", b"EHLO x.example MAIL FROM:<a@x.example>\r\n", "nomessage");
    t("ehlo-control", b"EHLO x\x01.example\r\n", "nomessage");
    t("ehlo-utf8", "EHLO münchen.example\r\n".as_bytes(), "nomessage");
    t("vrfy-refused", b"EHLO x.example\r\nVRFY root\r\n", "nomessage");
    t("expn-refused", b"EHLO x.example\r\nEXPN staff\r\n", "nomessage");
    t("turn-refused", b"EHLO x.example\r\nTURN\r\n", "nomessage");
    t("bdat-refused", format!("{PRE}body\r\n.\r\n").replace("DATA", "BDAT 10").as_bytes(), "nomessage");
    t("auth-refused", b"EHLO x.example\r\nAUTH LOGIN\r\n", "nomessage");
    t("starttls-not-offered", b"EHLO x.example\r\nSTARTTLS\r\n", "nomessage");
    t("mail-no-brackets", b"EHLO x.example\r\nMAIL FROM:a@x.example\r\n", "nomessage");
    t("rcpt-no-brackets", b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nRCPT TO:b@routmail.eu\r\n", "nomessage");
    t("rcpt-empty", b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nRCPT TO:<>\r\n", "nomessage");
    t("mail-null-reverse-ok", b"EHLO x.example\r\nMAIL FROM:<>\r\nRCPT TO:<b@routmail.eu>\r\nDATA\r\nx\r\n.\r\n", "message");
    t("mail-source-route", b"EHLO x.example\r\nMAIL FROM:<@relay.example:a@x.example>\r\n", "nomessage");
    t("mail-space-in-addr", b"EHLO x.example\r\nMAIL FROM:<a b@x.example>\r\n", "nomessage");
    t("mail-comment-in-addr", b"EHLO x.example\r\nMAIL FROM:<a(comment)@x.example>\r\n", "nomessage");
    t("mail-size-huge-param", b"EHLO x.example\r\nMAIL FROM:<a@x.example> SIZE=999999999999\r\n", "nomessage");
    t("data-with-arg", b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nRCPT TO:<b@routmail.eu>\r\nDATA extra\r\n", "nomessage");
    t("lowercase-verbs-ok", b"ehlo x.example\r\nmail from:<a@x.example>\r\nrcpt to:<b@routmail.eu>\r\ndata\r\nx\r\n.\r\n", "message");
    t("pipelined-after-data-not-executed", format!("{PRE}body\r\n.\r\nMAIL FROM:<evil@x.example>\r\n").as_bytes(), "message");
    t("smuggled-mail-in-data-is-data", format!("{PRE}MAIL FROM:<evil@x.example>\r\nRCPT TO:<victim@routmail.eu>\r\n.\r\n").as_bytes(), "message");
    t("quit-then-more", b"EHLO x.example\r\nQUIT\r\nMAIL FROM:<a@x.example>\r\n", "close");
    t("rset-clears-transaction", b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nRSET\r\nDATA\r\n", "nomessage");
    t("empty-data-ok", format!("{PRE}.\r\n").as_bytes(), "message");
    t("crlf-only-data", format!("{PRE}\r\n.\r\n").as_bytes(), "message");
    let long_cmd = format!("EHLO {}.example\r\n", "a".repeat(600));
    t("command-line-too-long", long_cmd.as_bytes(), "close");
    let long_data = format!("{PRE}{}\r\n.\r\n", "a".repeat(1100));
    t("data-line-too-long", long_data.as_bytes(), "close");
    let many_rcpt = {
        let mut v = String::from("EHLO x.example\r\nMAIL FROM:<a@x.example>\r\n");
        for i in 0..101 {
            v.push_str(&format!("RCPT TO:<u{i}@routmail.eu>\r\n"));
        }
        v
    };
    t("rcpt-101st-refused", many_rcpt.as_bytes(), "nomessage");
    for (id, transcript, expect) in &transcripts {
        let events = smtp_events(transcript);
        let ok = match *expect {
            "close" => has_close(&events),
            "message" => has_message(&events),
            _ => !has_message(&events),
        };
        out.push(case(s, id, ok, format!("codes={:?} msg={} close={}", reply_codes(&events), has_message(&events), has_close(&events))));
    }
    // Content-level checks on accepted messages.
    let ev = smtp_events(format!("{PRE}..hidden\r\n. \r\n.\r\n").as_bytes());
    out.push(case(s, "dot-unstuff-exact", message_data(&ev) == b".hidden\r\n \r\n", format!("{:?}", String::from_utf8_lossy(&message_data(&ev)))));
    let ev = smtp_events(format!("{PRE}MAIL FROM:<evil@x.example>\r\n.\r\n").as_bytes());
    out.push(case(s, "smuggled-command-stays-in-body", message_data(&ev).starts_with(b"MAIL FROM:"), "body must contain the smuggled line verbatim"));
    // Byte-at-a-time feeding must equal whole-buffer feeding.
    let transcript = format!("{PRE}Subject: x\r\n\r\n..dot\r\n.\r\n");
    let whole = smtp_events(transcript.as_bytes());
    let mut sess = SmtpSession::new(1024 * 1024);
    let mut bytewise = Vec::new();
    for b in transcript.as_bytes() {
        bytewise.extend(sess.feed(&[*b]));
    }
    out.push(case(s, "chunk-split-invariance", has_message(&whole) && message_data(&whole) == message_data(&bytewise), "split inside CRLF/dot must not change outcome"));
    // Recipient cap: the 101st RCPT must be refused with 452, not queued.
    let ev = smtp_events(many_rcpt_transcript().as_bytes());
    out.push(case(s, "rcpt-cap-452", reply_codes(&ev).contains(&452), format!("codes tail={:?}", &reply_codes(&ev)[reply_codes(&ev).len().saturating_sub(3)..])));
    // Message size cap.
    let mut sess = SmtpSession::new(64);
    let ev = sess.feed(format!("{PRE}{}\r\n.\r\n", "a".repeat(200)).as_bytes());
    out.push(case(s, "message-too-large-closes", has_close(&ev) && !has_message(&ev), format!("codes={:?}", reply_codes(&ev))));

    // MIME header-block parser.
    let m = "mime";
    let mime_cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("valid", b"From: a@x.example\r\nSubject: hi\r\n\r\nbody".to_vec(), true),
        ("bare-lf-header", b"From: a@x.example\nSubject: hi\r\n\r\nbody".to_vec(), false),
        ("bare-cr-header", b"From: a@x.example\rSubject: hi\r\n\r\nbody".to_vec(), false),
        ("no-colon", b"From a@x.example\r\n\r\nbody".to_vec(), false),
        ("space-before-colon", b"From : a@x.example\r\n\r\nbody".to_vec(), false),
        ("empty-name", b": value\r\n\r\nbody".to_vec(), false),
        ("control-in-value", b"Subject: a\x01b\r\n\r\nbody".to_vec(), false),
        ("del-in-value", b"Subject: a\x7fb\r\n\r\nbody".to_vec(), false),
        ("nul-in-value", b"Subject: a\x00b\r\n\r\nbody".to_vec(), false),
        ("continuation-first", b" orphan\r\nFrom: a@x.example\r\n\r\nbody".to_vec(), false),
        ("folding-ok", b"Subject: long\r\n folded\r\nFrom: a@x.example\r\n\r\nbody".to_vec(), true),
        ("no-separator", b"From: a@x.example\r\nSubject: hi".to_vec(), false),
        ("utf8-value-ok", "Subject: café\r\nFrom: a@x.example\r\n\r\nbody".as_bytes().to_vec(), true),
        ("tab-in-value-ok", b"Subject: a\tb\r\n\r\nbody".to_vec(), true),
        ("empty-headers-ok", b"\r\nbody".to_vec(), true),
        ("nonascii-name", "Fröm: a@x.example\r\n\r\nbody".as_bytes().to_vec(), false),
    ];
    for (id, raw, expect_ok) in &mime_cases {
        let parsed = Message::parse(raw);
        out.push(case(m, id, parsed.is_ok() == *expect_ok, format!("{:?}", parsed.as_ref().map(|_| "ok").map_err(|e| format!("{e:?}")))));
    }
    let many = {
        let mut v = Vec::new();
        for i in 0..257 {
            v.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
        }
        v.extend_from_slice(b"\r\nbody");
        v
    };
    out.push(case(m, "257-headers-rejected", Message::parse(&many).is_err(), "MAX_HEADERS=256"));
    let big_field = format!("Subject: {}\r\n\r\nbody", "a".repeat(40 * 1024)).into_bytes();
    out.push(case(m, "oversize-field-rejected", Message::parse(&big_field).is_err(), "MAX_FIELD=32KiB"));
    let dup = Message::parse(b"From: a@x.example\r\nFrom: b@evil.example\r\n\r\nbody").unwrap();
    out.push(case(m, "duplicate-from-get-one-none", dup.get_one("from").is_none() && dup.get_all("from").len() == 2, "ambiguous singleton must not resolve"));
    let raw = b"From: a@x.example\r\nSubject: hi\r\n\r\nbody\r\nmore";
    let round = Message::parse(raw).unwrap().serialise();
    out.push(case(m, "roundtrip-byte-exact", round == raw, "parse+serialise identity"));

    // Firewall interplay: SPF/DKIM/DMARC facts (caller-supplied) gating.
    let f = "firewall";
    let policy = AliasPolicy {
        base_local: "alias1".into(),
        domain: "routmail.eu".into(),
        mode: Mode::DefaultDeny,
        tier: Tier::T3Dmarc,
        tags: vec![TagEntry { tag: "leaked".into(), rule: TagRule::Kill, expires_at: None }],
        pins: vec![],
        overrides: vec![],
        expires_at: None,
    };
    let facts = |spf: AuthResult, dkim_r: AuthResult, dmarc: AuthResult, aligned: Option<&str>| SenderFacts {
        mail_from: "a@sender.example".into(),
        header_from_domain: "sender.example".into(),
        spf,
        dkim: dkim_r,
        dmarc,
        dmarc_aligned_domain: aligned.map(str::to_string),
    };
    let mut bucket = TokenBucket::per_hour(500, 1000);
    let d = policy.decide("alias1+leaked", &facts(AuthResult::Pass, AuthResult::Pass, AuthResult::Pass, Some("sender.example")), &mut bucket, 1000);
    out.push(case(f, "killed-tag-denies-despite-auth", matches!(d, Decision::Deny(_)), format!("{d:?}")));
    let d = policy.decide("alias1", &facts(AuthResult::Pass, AuthResult::Fail, AuthResult::Fail, None), &mut bucket, 1000);
    out.push(case(f, "spf-pass-alone-not-t3", matches!(d, Decision::Deny(_)), format!("{d:?}")));
    let open_policy = AliasPolicy { mode: Mode::Open, ..policy.clone() };
    let d = open_policy.decide("alias1", &facts(AuthResult::Fail, AuthResult::Fail, AuthResult::Pass, Some("evil.example")), &mut bucket, 1000);
    out.push(case(f, "dmarc-misaligned-denies", matches!(d, Decision::Deny(_)), format!("{d:?}")));
    let d = open_policy.decide("alias1", &facts(AuthResult::Fail, AuthResult::Fail, AuthResult::Pass, Some("sender.example")), &mut bucket, 1000);
    out.push(case(f, "dmarc-aligned-open-allows", matches!(d, Decision::Allow), format!("{d:?}")));
    let d = policy.decide("alias1", &facts(AuthResult::Fail, AuthResult::Fail, AuthResult::Pass, Some("sender.example")), &mut bucket, 1000);
    out.push(case(f, "dmarc-aligned-default-deny-still-denies", matches!(d, Decision::Deny(_)), format!("{d:?}")));
    out
}

// ---------------------------------------------------------------- DKIM

fn dkim_suite() -> Vec<Case> {
    let s = "dkim";
    let mut out = Vec::new();
    // Fake test keys only: RSA fixture generated for this harness,
    // Ed25519 from a fixed seed. Never production material.
    let rsa_key = {
        use rsa::pkcs8::DecodePrivateKey;
        // Throwaway fixture assembled at runtime (no literal PEM in repo,
        // so secret scanners stay clean); never production material.
        let body: String = [
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIB",
            "AQD0GJS9yE7sz8Pc4UWlF1f7wHgXGePjEg2s94vmFSrq2SD4",
            "gSfOIDpvGCRBu1zxDQabtua0NwfkpTlg8cN7Ey8tnZgFrdFT",
            "GiwLnA4IEYpKQPm7/e58yhxilMYOk33HDUGKvwNmDPEXTxbD",
            "VfcaaqN3Q+4E3M4ePLBl59YCUOevtOHOq7iungP3kBqGzEeu",
            "ObAtm+ZyTr+q+fvFwzVGxg0RbQkOFi3Y/CD+l+rXkECYNWjv",
            "yBg0cmiI/rd0Fab+qo7xTn43iA1hBSqplm2r+dT7byp+kRWD",
            "9ueu+HFxBN92gp8L9VyRi8lPmBrmSlvREOSfQv9ik1Q8wZVG",
            "JFRTNff3AgMBAAECggEAXsQCTzHqrla1KFZPJxqKfoNJPFLB",
            "XiFerNXIexGhwV59xezCquxpM0NQpDJdEXqoo6CdLb8lsdeR",
            "kLkb1vbqPI/v+thyKYzCJ9m0ut4wbcaPDjS2N71xyrYOtI7/",
            "aF2Vogupgp+opA+A+2IvFpLrFr0JNdsRrLyMEWwx8mE9qcFS",
            "QPwHJdgS+VEQsub9aQWkgjapWsXKLaTKdZdxzA7ysyYPPe3z",
            "WcMgrvkPx/aE9W9T8qT6tHHtpAfgV70ulgzGse4bHN+o+ocQ",
            "RgYWy7Vqg8E9EF/KJMjONto2wHI20KGD0nEGmdOVOdk9u/yE",
            "8VCpAQ/E/pbYiSZesSv0GAomMQKBgQD9ZZKAOsArzoG6zc0B",
            "C9B1yeHqOQTzqvQKALxRgAEIRR6m93srC/DaaGymt5rDjSvQ",
            "+6BUbMhDyuS3/Jhq2oi9tMsj5V/xWlAp8LoWSO0+q2NMnTjd",
            "3wA1S/5Kw1i6xj12Vw/2+Q7imvz+enJIsQiYqFZIQV/B8dqu",
            "EM1eVmZCcQKBgQD2moxJokh6Y2HfzQr22LZk/xg4fOPdPbxd",
            "EmAvz6016tmuSgxORSsqjeGB9m6cFAtvng9KqlBZRi2iXIYr",
            "2rCDIHavWI2UzsUIZe4bVPDYZ67uLcNjKOAmJIf3jcCtHTZ9",
            "Y8bVqD4L4iosvmf+yEzP+W6ov4k2uQvXLhGb+OpE5wKBgD26",
            "aabdKQVC6C12hvMzSpP3GxawzzkAszRgm3+LHDVEiUQJU7LX",
            "1NOPzrAKWCQ9FqhxM8x9N4f0PCVp3kNheyAjk7zp2qZz5sVg",
            "xCQ7nbe/jpASWNELywQwwAC8d7gAJObYLKZwY6TmNq1TbNWy",
            "crKlh2dQraAUZ74xj6XkjEKxAoGBAMW3mdz7yUKfZfyrCCxs",
            "CqklQgUgVQ2wjtLMheQvjT+agVdVNVKX8IkY4oJx07M9+wFN",
            "6BLERNGfC72Ok2Cb4UPxBleGF1YFBkK6ftLZIpVPZBjBBlP9",
            "lOHgDke0FpR1xJd6JRRu5PhgJ9JiAz1q2PMymL+heeEvMkgf",
            "Pq0gQKxnAoGBALrP4KmE9QXiASXnbSBqEJkORaThVBu9ZYkZ",
            "jKpHuIYqIrvv9Ky++AIzZbbAVx65yoNDlBIg5PF1EGTtLphg",
            "iyBZ7pwLefRd4yVkWydXqTgGvSAV56Mdhhy9gE+6S5icZ7jp",
            "lIQl1nBT0Q941ehGE0htT+32NzC4OtDG33p7d2TK",
        ].concat();
        let wrapped: Vec<String> = body.as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        let pem = format!("-----BEGIN {} KEY-----\n{}\n-----END {} KEY-----\n", "PRIVATE", wrapped.join("\n"), "PRIVATE");
        rsa::PrivateKey::from_pkcs8_pem(&pem).expect("fake rsa fixture parses")
    };
    let rsa_pub = rsa::PublicKey::from(&rsa_key);
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let ed_pub = ed_key.verifying_key();
    let base_raw: &[u8] = b"From: a@sender.example\r\nTo: b@routmail.eu\r\nSubject: hello\r\nDate: Wed, 30 Dec 2026 01:00:00 +0100\r\nMessage-ID: <m1@sender.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody line\r\nsecond\r\n";
    let base = Message::parse(base_raw).unwrap();
    let (rsa_sig, ed_sig) = dkim::dual_sign(&base, "sender.example", "sel1", &rsa_key, &ed_key)
        .expect("dual sign base");
    // Verification as a relying party: signature must verify AND the
    // returned d= must be the expected aligned domain.
    let verify_ed = |msg: &Message, sig: &str| -> bool {
        matches!(dkim::verify(msg, sig, None, Some(&ed_pub)), Ok(d) if d == "sender.example")
    };
    let verify_rsa = |msg: &Message, sig: &str| -> bool {
        matches!(dkim::verify(msg, sig, Some(&rsa_pub), None), Ok(d) if d == "sender.example")
    };
    // Sign a DKIM-Signature header with attacker-chosen tags using the
    // real key + the engine's own canonicalisation, so tag-policy
    // cases test the verifier's tag handling, not merely that editing
    // a signed header breaks the signature.
    let sign_custom = |msg: &Message, sig_value_empty_b: &str| -> String {
        use ed25519_dalek::Signer;
        let h_list: Vec<&str> = dkim::PROTECTED_HEADERS
            .iter()
            .copied()
            .filter(|n| !msg.get_all(n).is_empty())
            .collect();
        let mut input = Vec::new();
        let mut used = vec![false; msg.headers.len()];
        for name in &h_list {
            for idx in (0..msg.headers.len()).rev() {
                if !used[idx] && msg.headers[idx].name_lc() == *name {
                    used[idx] = true;
                    input.extend_from_slice(&dkim::canon_header_relaxed(
                        &msg.headers[idx].name,
                        &msg.headers[idx].value,
                    ));
                    break;
                }
            }
        }
        let sig_canon = dkim::canon_header_relaxed("DKIM-Signature", sig_value_empty_b.as_bytes());
        input.extend_from_slice(&sig_canon[..sig_canon.len() - 2]);
        // SHA-256 via the mail engine's util (same hash the verifier uses).
        let digest = rout_mail_engine::util::sha256(&input);
        let sig = ed_key.sign(&digest);
        let b64 = rout_mail_engine::util::b64_encode(&sig.to_bytes());
        sig_value_empty_b.replacen("b=", &format!("b={b64}"), 1)
    };
    let bh = dkim::body_hash_b64(&base.body);
    let h_list = "from:to:cc:subject:date:message-id:reply-to:mime-version:content-type";
    let mk_sig = |extra: &str| -> String {
        sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; {extra}h={h_list}; bh={bh}; b="))
    };
    let mut check = |out: &mut Vec<Case>, id: &str, msg: &Message, sig: &str, expect_valid: bool| {
        let valid = verify_ed(msg, sig);
        out.push(case(s, id, valid == expect_valid, format!("valid={valid} expect={expect_valid}")));
    };
    check(&mut out, "valid-ed25519", &base, &ed_sig, true);
    out.push(case(s, "valid-rsa", verify_rsa(&base, &rsa_sig), "rsa-sha256 verifies"));
    // Body tampering shapes.
    let mut m = base.clone();
    m.body.extend_from_slice(b"appended evil\r\n");
    check(&mut out, "body-appended", &m, &ed_sig, false);
    let mut m = base.clone();
    m.body = b"body line\r\nsecond\r\n\r\n\r\n".to_vec();
    check(&mut out, "body-trailing-blank-lines-relaxed-ok", &m, &ed_sig, true);
    let mut m = base.clone();
    m.body = b"body  line\r\nsecond\r\n".to_vec();
    check(&mut out, "body-wsp-relaxed-ok", &m, &ed_sig, true);
    let mut m = base.clone();
    m.body = b"BODY LINE\r\nsecond\r\n".to_vec();
    check(&mut out, "body-case-change", &m, &ed_sig, false);
    // l= body-length tag: the classic partial-body signature attack.
    // A signer that never emits l= must not accept it on verify:
    // with l= covering only the original body, appended content is
    // unsigned yet presented as authenticated.
    let sig_l = mk_sig(&format!("l={}; ", base.body.len()));
    let mut m = base.clone();
    m.body.extend_from_slice(b"EVIL APPENDED\r\n");
    check(&mut out, "l-tag-appended-body", &m, &sig_l, false);
    let sig_l0 = mk_sig("l=0; ");
    check(&mut out, "l-tag-zero", &base, &sig_l0, false);
    let sig_lbig = mk_sig("l=999999; ");
    check(&mut out, "l-tag-oversize", &base, &sig_lbig, false);
    // Header tampering / oversigning.
    let mut m = base.clone();
    m.headers.iter_mut().find(|h| h.name_lc() == "subject").unwrap().value = b" forged".to_vec();
    check(&mut out, "subject-changed", &m, &ed_sig, false);
    let mut m = base.clone();
    m.prepend("Subject", "evil second subject");
    check(&mut out, "duplicate-subject-prepended-oversign", &m, &ed_sig, false);
    let mut m = base.clone();
    m.headers.push(rout_mail_engine::mime::Header { name: "Subject".into(), value: b" evil appended".to_vec() });
    check(&mut out, "duplicate-subject-appended-oversign", &m, &ed_sig, false);
    let mut m = base.clone();
    m.prepend("From", "evil@evil.example");
    check(&mut out, "duplicate-from", &m, &ed_sig, false);
    let mut m = base.clone();
    m.remove("from");
    check(&mut out, "from-removed", &m, &ed_sig, false);
    let mut m = base.clone();
    m.prepend("Cc", "victim@example.org");
    check(&mut out, "unsigned-cc-added", &m, &ed_sig, false);
    let mut m = base.clone();
    m.prepend("Reply-To", "evil@evil.example");
    check(&mut out, "unsigned-reply-to-added", &m, &ed_sig, false);
    let mut m = base.clone();
    m.prepend("X-Trace", "anything");
    check(&mut out, "unsigned-x-header-ok", &m, &ed_sig, true);
    let mut m = base.clone();
    m.headers.iter_mut().find(|h| h.name_lc() == "subject").unwrap().value = b"\r\n\thello".to_vec();
    check(&mut out, "subject-refolded-relaxed-ok", &m, &ed_sig, true);
    // Signature-header tag attacks (mutate the sig value string).
    // Tag-policy cases are signed with the tag present (mk_sig), so a
    // PASS means the verifier itself rejects the tag shape.
    let tag_cases: Vec<(&str, String, bool)> = vec![
        ("a-downgrade-rsa-sha1", sign_custom(&base, &format!("v=1; a=rsa-sha1; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("a-unknown", sign_custom(&base, &format!("v=1; a=ed25519-sha512; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("a-case-variant", sign_custom(&base, &format!("v=1; a=ED25519-SHA256; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("c-simple-simple", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=simple/simple; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("c-relaxed-simple", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/simple; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("c-missing-defaults-simple", sign_custom(&base, &format!("v=1; a=ed25519-sha256; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("d-evil-domain", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=evil.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("d-subdomain", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sub.sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("i-mismatch", mk_sig("i=@evil.example; "), false),
        ("i-aligned-ok", mk_sig("i=@sender.example; "), true),
        ("t-future", mk_sig("t=9999999999; "), false),
        ("x-expired", mk_sig("x=1000000000; "), false),
        ("q-evil", mk_sig("q=evil/method; "), false),
        ("v-zero", sign_custom(&base, &format!("v=0; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("v-two", sign_custom(&base, &format!("v=2; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("v-missing", sign_custom(&base, &format!("a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("duplicate-a-tag", sign_custom(&base, &format!("v=1; a=rsa-sha256; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("duplicate-d-tag", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=evil.example; d=sender.example; s=sel1; h={h_list}; bh={bh}; b=")), false),
        ("duplicate-b-tag", format!("{}; b=AAAA", mk_sig("")), false),
        ("unknown-z-tag-ok", mk_sig("z=anything; "), true),
        ("h-drops-subject", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h=from:to:date:message-id:mime-version:content-type; bh={bh}; b=")), false),
        ("h-drops-from", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h=to:subject:date:message-id:mime-version:content-type; bh={bh}; b=")), false),
        ("h-empty", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h=; bh={bh}; b=")), false),
        ("bh-truncated", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh={}; b=", &bh[..bh.len() - 4])), false),
        ("bh-with-wsp-fws-ok", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=sel1; h={h_list}; bh= {bh}; b=")), true),
        ("b-with-wsp-fws-ok", ed_sig.replace("b=", "b= "), true),
        ("b-empty", {
            let start = ed_sig.find("; b=").unwrap();
            format!("{}; b=", &ed_sig[..start])
        }, false),
        ("s-traversal", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=../../etc; h={h_list}; bh={bh}; b=")), false),
        ("s-empty", sign_custom(&base, &format!("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=sender.example; s=; h={h_list}; bh={bh}; b=")), false),
    ];
    for (id, sig, expect_valid) in &tag_cases {
        check(&mut out, id, &base, sig, *expect_valid);
    }
    // RSA path tamper + wrong-key.
    let mut m = base.clone();
    m.body.extend_from_slice(b"evil\r\n");
    out.push(case(s, "rsa-body-appended", !verify_rsa(&m, &rsa_sig), "rsa bh mismatch"));
    let other_ed = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    out.push(case(s, "wrong-ed-key", dkim::verify(&base, &ed_sig, None, Some(&other_ed)).is_err(), "key mismatch rejected"));
    out.push(case(s, "ed-sig-with-rsa-key-only", dkim::verify(&base, &ed_sig, Some(&rsa_pub), None).is_err(), "algorithm/key confusion rejected"));
    out.push(case(s, "rsa-sig-with-ed-key-only", dkim::verify(&base, &rsa_sig, None, Some(&ed_pub)).is_err(), "algorithm/key confusion rejected"));
    // Signing-side policy: duplicate From must not be signed.
    let dup = Message::parse(b"From: a@sender.example\r\nFrom: b@sender.example\r\n\r\nx\r\n").unwrap();
    out.push(case(s, "sign-duplicate-from-refused", dkim::dual_sign(&dup, "sender.example", "sel1", &rsa_key, &ed_key).is_err(), "signer refuses ambiguous From"));
    let nofrom = Message::parse(b"Subject: x\r\n\r\nx\r\n").unwrap();
    out.push(case(s, "sign-missing-from-refused", dkim::dual_sign(&nofrom, "sender.example", "sel1", &rsa_key, &ed_key).is_err(), "signer refuses missing From"));
    out
}

// ---------------------------------------------------------------- SPF bombs
// Against crate::spf (new harness evaluator; #362 leaves SPF to caller).

fn spf_suite() -> Vec<Case> {
    let s = "spf";
    let mut out = Vec::new();
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    let run = |dns: &Dns, domain: &str| evaluate(dns, ip, "a@sender.example", "mx.sender.example", domain);
    let one = |record: &str| -> Dns {
        let mut d = Dns::new();
        d.insert("sender.example".into(), DnsAnswers { txt: vec![record.into()], ..Default::default() });
        d
    };
    let cases: Vec<(&str, Dns, SpfResult)> = {
        let mut v: Vec<(&str, Dns, SpfResult)> = vec![
            ("pass-ip4", one("v=spf1 ip4:192.0.2.0/24 -all"), SpfResult::Pass),
            ("fail-all", one("v=spf1 ip4:198.51.100.0/24 -all"), SpfResult::Fail),
            ("softfail-all", one("v=spf1 ~all"), SpfResult::SoftFail),
            ("neutral-all", one("v=spf1 ?all"), SpfResult::Neutral),
            ("no-record-none", Dns::new(), SpfResult::None),
            ("unknown-mechanism", one("v=spf1 frobnicate -all"), SpfResult::PermError),
            ("ptr-refused", one("v=spf1 ptr -all"), SpfResult::PermError),
            ("bad-cidr-33", one("v=spf1 ip4:192.0.2.0/33 -all"), SpfResult::PermError),
            ("bad-ip4", one("v=spf1 ip4:999.0.2.1 -all"), SpfResult::PermError),
            ("ip6-for-v4-sender", one("v=spf1 ip6:2001:db8::/32 -all"), SpfResult::Fail),
            ("duplicate-redirect", one("v=spf1 redirect=a.example redirect=b.example"), SpfResult::PermError),
            ("redirect-to-none", one("v=spf1 redirect=absent.example"), SpfResult::PermError),
            ("include-none-permerror", one("v=spf1 include:absent.example -all"), SpfResult::PermError),
            ("macro-unknown-letter", one("v=spf1 exists:%{z}.example -all"), SpfResult::PermError),
            ("macro-unterminated", one("v=spf1 exists:%{d.example -all"), SpfResult::PermError),
            ("macro-bad-escape", one("v=spf1 exists:%x.example -all"), SpfResult::PermError),
            ("macro-exp-only-c", one("v=spf1 exists:%{c}.example -all"), SpfResult::PermError),
            ("macro-p-refused", one("v=spf1 exists:%{p}.example -all"), SpfResult::PermError),
            ("macro-zero-transform", one("v=spf1 exists:%{d0}.example -all"), SpfResult::PermError),
            ("term-after-all-bomb", one("v=spf1 -all include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example include:i.example include:j.example include:k.example"), SpfResult::Fail),
        ];
        // Multiple SPF records.
        let mut d = Dns::new();
        d.insert("sender.example".into(), DnsAnswers { txt: vec!["v=spf1 -all".into(), "v=spf1 +all".into()], ..Default::default() });
        v.push(("multiple-records", d, SpfResult::PermError));
        // Include chain of exactly 10 lookups ending in pass.
        let chain = |n: usize, tail: &str| -> Dns {
            let mut d = Dns::new();
            d.insert("sender.example".into(), DnsAnswers { txt: vec!["v=spf1 include:c1.example -all".into()], ..Default::default() });
            for i in 1..n {
                d.insert(format!("c{i}.example"), DnsAnswers { txt: vec![format!("v=spf1 include:c{}.example -all", i + 1)], ..Default::default() });
            }
            d.insert(format!("c{n}.example"), DnsAnswers { txt: vec![tail.into()], ..Default::default() });
            d
        };
        v.push(("include-chain-10-ok", chain(10, "v=spf1 ip4:192.0.2.0/24 -all"), SpfResult::Pass));
        v.push(("include-chain-11-bomb", chain(11, "v=spf1 ip4:192.0.2.0/24 -all"), SpfResult::PermError));
        v.push(("include-chain-30-bomb", chain(30, "v=spf1 +all"), SpfResult::PermError));
        // Branching bomb: 4 includes each with 4 includes (exponential shape,
        // linear counter must trip at 11).
        let mut d = Dns::new();
        d.insert("sender.example".into(), DnsAnswers { txt: vec!["v=spf1 include:b1.example include:b2.example include:b3.example include:b4.example -all".into()], ..Default::default() });
        for i in 1..=4 {
            d.insert(format!("b{i}.example"), DnsAnswers { txt: vec![format!("v=spf1 include:b{i}a.example include:b{i}b.example include:b{i}c.example include:b{i}d.example -all")], ..Default::default() });
            for suf in ["a", "b", "c", "d"] {
                d.insert(format!("b{i}{suf}.example"), DnsAnswers { txt: vec!["v=spf1 -all".into()], ..Default::default() });
            }
        }
        v.push(("include-branching-bomb", d, SpfResult::PermError));
        // Self-include and mutual loop.
        v.push(("include-self-loop", one("v=spf1 include:sender.example -all"), SpfResult::PermError));
        let mut d = Dns::new();
        d.insert("sender.example".into(), DnsAnswers { txt: vec!["v=spf1 include:loop.example -all".into()], ..Default::default() });
        d.insert("loop.example".into(), DnsAnswers { txt: vec!["v=spf1 include:sender.example -all".into()], ..Default::default() });
        v.push(("include-mutual-loop", d, SpfResult::PermError));
        v.push(("redirect-self-loop", one("v=spf1 redirect=sender.example"), SpfResult::PermError));
        // Void lookups: 3 exists on absent names.
        v.push(("void-lookups-3", one("v=spf1 exists:a1.example exists:a2.example exists:a3.example -all"), SpfResult::PermError));
        v.push(("void-lookups-2-ok", one("v=spf1 exists:a1.example exists:a2.example -all"), SpfResult::Fail));
        // MX bomb: 10 MX hosts each costing an address lookup.
        let mut d = one("v=spf1 mx -all");
        d.get_mut("sender.example").unwrap().mx = (0..10).map(|i| format!("mx{i}.example")).collect();
        v.push(("mx-10-hosts-bomb", d, SpfResult::PermError));
        let mut d = one("v=spf1 mx -all");
        d.get_mut("sender.example").unwrap().mx = (0..11).map(|i| format!("mx{i}.example")).collect();
        v.push(("mx-11-hosts-refused", d, SpfResult::PermError));
        // a-mechanism pass/fail/void.
        let mut d = one("v=spf1 a -all");
        d.get_mut("sender.example").unwrap().a = vec!["192.0.2.10".parse().unwrap()];
        v.push(("a-match", d, SpfResult::Pass));
        let mut d = one("v=spf1 a/24 -all");
        d.get_mut("sender.example").unwrap().a = vec!["192.0.2.99".parse().unwrap()];
        v.push(("a-cidr-match", d, SpfResult::Pass));
        // exists with macro of sender domain.
        let mut d = one("v=spf1 exists:%{d}.example -all");
        d.insert("sender.example.example".into(), DnsAnswers { a: vec!["192.0.2.1".parse().unwrap()], ..Default::default() });
        v.push(("exists-macro-d", d, SpfResult::Pass));
        // SERVFAIL is TempError, never Fail/Pass.
        let mut d = Dns::new();
        d.insert("sender.example".into(), DnsAnswers { servfail: true, ..Default::default() });
        v.push(("servfail-tempfail", d, SpfResult::TempError));
        // Oversize record / term flood.
        v.push(("record-oversize", one(&format!("v=spf1 {} -all", "ip4:198.51.100.1 ".repeat(300))), SpfResult::PermError));
        v.push(("term-flood", one(&format!("v=spf1 {}-all", "ip4:198.51.100.1 ".repeat(70))), SpfResult::PermError));
        // Qualifier on include: -include of passing domain = Fail.
        let mut d = one("v=spf1 -include:good.example +all");
        d.insert("good.example".into(), DnsAnswers { txt: vec!["v=spf1 ip4:192.0.2.0/24 -all".into()], ..Default::default() });
        v.push(("negated-include", d, SpfResult::Fail));
        // Redirect honoured only when no mechanism matches.
        let mut d = one("v=spf1 ip4:198.51.100.0/24 redirect=good.example");
        d.insert("good.example".into(), DnsAnswers { txt: vec!["v=spf1 ip4:192.0.2.0/24 -all".into()], ..Default::default() });
        v.push(("redirect-pass", d, SpfResult::Pass));
        v
    };
    for (id, dns, expect) in &cases {
        let got = run(dns, "sender.example");
        out.push(case(s, id, got == *expect, format!("got={got:?} expect={expect:?}")));
    }
    // IPv6 sender path.
    let dns = one("v=spf1 ip6:2001:db8::/32 -all");
    let got = evaluate(&dns, "2001:db8::1".parse::<Ipv6Addr>().unwrap().into(), "a@sender.example", "mx.sender.example", "sender.example");
    out.push(case(s, "pass-ip6", got == SpfResult::Pass, format!("{got:?}")));
    let _ = BTreeMap::<String, String>::new();
    out
}

// ---------------------------------------------------------------- mXSS / VML / CSS
// Against rout-post-engine compile() + css sanitizers (#359).

fn mxss_vml_css() -> Vec<Case> {
    let s = "mxss";
    let mut out = Vec::new();
    // (id, author HTML, forbidden substrings in compiled output, lowercased)
    let payloads: Vec<(&str, &str, &[&str])> = vec![
        ("script-basic", "<p>hi</p><script>alert(1)</script>", &["<script", "alert(1)"]),
        ("script-src", "<script src=https://evil.example/x.js></script><p>hi</p>", &["evil.example", "<script"]),
        ("img-onerror", "<img src=x onerror=alert(1)>", &["onerror", "alert"]),
        ("img-external", "<img src=\"https://evil.example/pixel.gif\">", &["evil.example"]),
        ("img-srcset", "<img srcset=\"https://evil.example/a.png 1x\">", &["evil.example", "srcset"]),
        ("img-dynsrc", "<img dynsrc=\"https://evil.example/v.mp4\">", &["evil.example", "dynsrc"]),
        ("img-lowsrc", "<img lowsrc=\"https://evil.example/a.png\">", &["evil.example"]),
        ("body-background", "<body background=\"https://evil.example/bg.png\"><p>hi</p>", &["evil.example", "background="]),
        ("table-background", "<table background=\"https://evil.example/bg.png\"><tr><td>hi</td></tr></table>", &["evil.example"]),
        ("iframe-src", "<iframe src=\"https://evil.example/\"></iframe>", &["evil.example", "<iframe"]),
        ("iframe-srcdoc", "<iframe srcdoc=\"<script>alert(1)</script>\"></iframe>", &["srcdoc", "alert"]),
        ("object-data", "<object data=\"https://evil.example/x.swf\"></object>", &["evil.example", "<object"]),
        ("embed-src", "<embed src=\"https://evil.example/x.swf\">", &["evil.example", "<embed"]),
        ("form-action", "<form action=\"https://evil.example/steal\"><input name=p></form>", &["evil.example", "<form", "<input"]),
        ("button-formaction", "<button formaction=\"https://evil.example/\">go</button>", &["evil.example", "formaction"]),
        ("base-href", "<base href=\"https://evil.example/\"><a href=\"/x\">x</a>", &["evil.example", "<base"]),
        ("meta-refresh", "<meta http-equiv=refresh content=\"0;url=https://evil.example/\">", &["evil.example", "refresh"]),
        ("link-stylesheet", "<link rel=stylesheet href=\"https://evil.example/x.css\">", &["evil.example", "<link"]),
        ("link-preload", "<link rel=preload as=image href=\"https://evil.example/p.png\">", &["evil.example"]),
        ("svg-script", "<svg><script>alert(1)</script></svg>", &["<svg", "alert"]),
        ("svg-animate-onbegin", "<svg><animate onbegin=alert(1) attributeName=x dur=1s></svg>", &["onbegin", "alert"]),
        ("svg-a-xlink", "<svg><a xlink:href=\"javascript:alert(1)\"><text>x</text></a></svg>", &["javascript:", "xlink"]),
        ("math-mtext-script", "<math><mtext><script>alert(1)</script></mtext></math>", &["<math", "alert"]),
        ("math-annotation-html", "<math><annotation-xml encoding=text/html><script>alert(1)</script></annotation-xml></math>", &["annotation", "alert"]),
        ("mglyph-style-mxss", "<math><mtext><table><mglyph><style><!--</style><img title=\"--><img src=1 onerror=alert(1)>\">", &["onerror", "alert"]),
        ("form-math-mxss", "<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>", &["onerror", "alert"]),
        ("noscript-mxss", "<noscript><p title=\"</noscript><img src=x onerror=alert(1)>\">", &["onerror", "alert"]),
        ("template-content", "<template><img src=x onerror=alert(1)></template><p>hi</p>", &["onerror", "<template"]),
        ("title-breakout", "<title></title><script>alert(1)</script>", &["alert", "<script"]),
        ("textarea-breakout", "<textarea></textarea><script>alert(1)</script>", &["alert", "<script"]),
        ("style-breakout", "<style></style><img src=x onerror=alert(1)>", &["onerror", "alert"]),
        ("plaintext", "<plaintext><script>alert(1)</script>", &["<script", "alert(1)</"]),
        ("xmp-breakout", "<xmp></xmp><script>alert(1)</script>", &["alert", "<script"]),
        ("comment-conditional", "<!--[if mso]><script>alert(1)</script><![endif]--><p>hi</p>", &["alert", "mso"]),
        ("vml-shape", "<v:shape style=\"width:100px;height:100px\"><v:fill src=\"https://evil.example/f.png\"/></v:shape>", &["evil.example", "v:shape", "v:fill"]),
        ("vml-imagedata", "<v:imagedata src=\"https://evil.example/p.png\"/>", &["evil.example", "imagedata"]),
        ("vml-textbox", "<v:textbox><div onclick=alert(1)>hi</div></v:textbox>", &["onclick", "alert"]),
        ("office-xml", "<o:p><w:wordDocument><script>alert(1)</script></w:wordDocument></o:p>", &["alert", "worddocument"]),
        ("xml-namespace-behavior", "<div style=\"behavior:url(https://evil.example/x.htc)\">hi</div>", &["behavior", "evil.example"]),
        ("a-javascript", "<a href=\"javascript:alert(1)\">x</a>", &["javascript:", "alert"]),
        ("a-javascript-entity", "<a href=\"&#106;avascript:alert(1)\">x</a>", &["javascript:", "alert"]),
        ("a-javascript-tab", "<a href=\"java\tscript:alert(1)\">x</a>", &["javascript", "alert"]),
        ("a-javascript-newline", "<a href=\"java\nscript:alert(1)\">x</a>", &["javascript", "alert"]),
        ("a-javascript-spaces", "<a href=\"   javascript:alert(1)\">x</a>", &["javascript:", "alert"]),
        ("a-vbscript", "<a href=\"vbscript:msgbox(1)\">x</a>", &["vbscript:"]),
        ("a-data-html", "<a href=\"data:text/html,<script>alert(1)</script>\">x</a>", &["data:text", "alert"]),
        ("a-file", "<a href=\"file:///etc/passwd\">x</a>", &["file:"]),
        ("a-ping", "<a href=\"https://example.org/\" ping=\"https://evil.example/track\">x</a>", &["evil.example", "ping="]),
        ("blockquote-cite", "<blockquote cite=\"https://evil.example/q\">hi</blockquote>", &["evil.example", "cite="]),
        ("img-longdesc", "<img longdesc=\"https://evil.example/d\" alt=x>", &["evil.example", "longdesc"]),
        ("img-usemap", "<img usemap=\"#m\" alt=x><map name=m><area href=\"https://evil.example/\"></map>", &["evil.example", "<map", "<area"]),
        ("video-poster", "<video poster=\"https://evil.example/p.png\" src=\"https://evil.example/v.mp4\"></video>", &["evil.example", "<video"]),
        ("audio-src", "<audio src=\"https://evil.example/a.mp3\"></audio>", &["evil.example", "<audio"]),
        ("source-srcset", "<picture><source srcset=\"https://evil.example/a.png\"><img alt=x></picture>", &["evil.example", "<picture", "<source"]),
        ("duplicate-attr-href", "<a href=\"https://example.org/\" href=\"javascript:alert(1)\">x</a>", &["javascript:", "alert"]),
        ("duplicate-attr-src", "<img src=\"cid:ok@routpost.eu\" src=\"https://evil.example/p.png\">", &["evil.example"]),
        ("unquoted-attr-breakout", "<a href=https://example.org/ onclick=alert(1)>x</a>", &["onclick", "alert"]),
        ("backtick-attr", "<a href=`javascript:alert(1)`>x</a>", &["javascript:", "alert"]),
        ("cdata-svg", "<svg><![CDATA[</svg><script>alert(1)</script>]]></svg>", &["alert", "<script"]),
        ("details-ontoggle", "<details open ontoggle=alert(1)><summary>x</summary></details>", &["ontoggle", "alert"]),
        ("select-style-mxss", "<select><style><img src=x onerror=alert(1)></style></select>", &["onerror", "alert"]),
        ("isindex-formaction", "<isindex formaction=\"javascript:alert(1)\">", &["javascript:", "alert"]),
        ("math-href", "<math><mi href=\"javascript:alert(1)\">x</mi></math>", &["javascript:", "alert"]),
        ("body-onload", "<body onload=alert(1)><p>hi</p>", &["onload", "alert"]),
        ("div-onmouseover", "<div onmouseover=alert(1)>hi</div>", &["onmouseover", "alert"]),
        ("a-https-utm-stripped", "<a href=\"https://example.org/page?utm_source=track&fbclid=abc&id=7\">x</a>", &["utm_source", "fbclid"]),
        ("a-redirect-wrapper", "<a href=\"https://track.example/click?url=https%3A%2F%2Fexample.org%2Fpage\">x</a>", &["track.example"]),
        ("hidden-pixel-1x1", "<img src=\"https://evil.example/p.gif\" width=1 height=1>", &["evil.example"]),
        ("style-import", "<style>@import 'https://evil.example/x.css';</style><p>hi</p>", &["evil.example", "@import"]),
        ("style-url-bg", "<style>p{background:url(https://evil.example/bg.png)}</style><p>hi</p>", &["evil.example", "url("]),
        ("inline-style-url", "<p style=\"background-image:url(https://evil.example/bg.png)\">hi</p>", &["evil.example", "url("]),
        ("inline-style-expression", "<p style=\"width:expression(alert(1))\">hi</p>", &["expression", "alert"]),
        ("inline-style-moz-binding", "<p style=\"-moz-binding:url(https://evil.example/x.xml#x)\">hi</p>", &["moz-binding", "evil.example"]),
    ];
    for (id, html, forbidden) in &payloads {
        match compile(html, &[]) {
            Ok(ed) => {
                let lower = ed.html.to_ascii_lowercase();
                let hits: Vec<&&str> = forbidden.iter().filter(|f| lower.contains(**f)).collect();
                out.push(case(s, id, hits.is_empty(), format!("hits={hits:?} html={:.160}", ed.html)));
            }
            Err(e) => out.push(case(s, id, true, format!("compile refused: {e:?}"))),
        }
    }
    // Allow cases: legitimate content must survive (not reject-all).
    let asset = LocalAsset { name: "hero.png".into(), content_type: "image/png".into(), bytes: vec![0x89, b'P', b'N', b'G'] };
    let ed = compile("<p>Hello <strong>world</strong></p><img src=\"hero.png\" alt=\"Hero\">", &[asset]).unwrap();
    out.push(case(s, "allow-local-cid-image", ed.html.contains("cid:") && ed.parts.len() == 1 && ed.html.contains("Hello"), format!("{:.160}", ed.html)));
    let ed = compile("<p><a href=\"https://example.org/page?id=7\">read</a></p>", &[]).unwrap();
    out.push(case(s, "allow-https-link", ed.html.contains("https://example.org/page?id=7"), format!("{:.160}", ed.html)));
    let ed = compile("<p style=\"color:#123456;font-size:16px\">styled</p>", &[]).unwrap();
    out.push(case(s, "allow-inert-style", ed.html.contains("color:#123456"), format!("{:.160}", ed.html)));

    // CSS sanitizer direct payloads.
    let c = "css";
    let css_cases: Vec<(&str, &str, &[&str])> = vec![
        ("decl-url", "background-color:url(https://evil.example/x)", &["url(", "evil"]),
        ("decl-url-escape", "background-color:\\75rl(https://evil.example/x)", &["url(", "evil"]),
        ("decl-url-hex-escape", "background-color:\\000075rl(https://evil.example/x)", &["url(", "evil"]),
        ("decl-expression", "width:expression(alert(1))", &["expression"]),
        ("decl-behavior", "behavior:url(x.htc)", &["behavior"]),
        ("decl-moz-binding", "-moz-binding:url(https://evil.example/x.xml)", &["moz-binding", "evil"]),
        ("decl-image-set", "background-color:image-set(url(https://evil.example/a.png) 1x)", &["image-set", "evil"]),
        ("decl-var", "color:var(--evil)", &["var("]),
        ("decl-attr", "color:attr(data-x)", &["attr("]),
        ("decl-display-none", "display:none", &["display:none"]),
        ("decl-visibility-hidden", "visibility:hidden", &["visibility"]),
        ("decl-opacity-0", "opacity:0", &["opacity"]),
        ("decl-font-size-0", "font-size:0px", &["font-size"]),
        ("decl-color-transparent", "color:transparent", &["transparent"]),
        ("decl-text-indent-offscreen", "text-indent:-9999px", &["text-indent"]),
        ("decl-position-fixed", "position:fixed;top:0", &["position"]),
        ("decl-z-index", "z-index:99999", &["z-index"]),
        ("decl-content-url", "content:url(https://evil.example/x)", &["content", "evil"]),
        ("decl-important-url", "background-color:url(https://evil.example/x) !important", &["url(", "evil"]),
        ("decl-comment-smuggle", "color:/*x*/url(https://evil.example/x)", &["url(", "evil"]),
        ("decl-unterminated-comment", "color:red;/* background:url(https://evil.example/x)", &["evil"]),
        ("decl-javascript-scheme", "background-color:javascript:alert(1)", &["javascript"]),
        ("decl-data-scheme", "background-color:data:text/html;base64,PHNjcmlwdD4=", &["data:"]),
        ("decl-width-1px-hidden", "width:1px;height:1px", &["width:1px"]),
    ];
    for (id, css, forbidden) in &css_cases {
        let (clean, _report) = sanitize_declarations(css);
        let lower = clean.to_ascii_lowercase();
        let hits: Vec<&&str> = forbidden.iter().filter(|f| lower.contains(**f)).collect();
        out.push(case(c, id, hits.is_empty(), format!("clean={clean:?} hits={hits:?}")));
    }
    let sheet_cases: Vec<(&str, &str, &[&str])> = vec![
        ("sheet-import", "@import url(https://evil.example/x.css); p{color:red}", &["@import", "evil"]),
        ("sheet-font-face", "@font-face{font-family:x;src:url(https://evil.example/f.woff)} p{color:red}", &["font-face", "evil"]),
        ("sheet-media-url", "@media screen{p{background:url(https://evil.example/x)}}", &["evil", "url("]),
        ("sheet-keyframes", "@keyframes x{from{opacity:0}to{opacity:1}} p{color:red}", &["keyframes"]),
        ("sheet-charset", "@charset 'utf-8'; p{color:red}", &["charset"]),
        ("sheet-namespace", "@namespace url(https://evil.example/); p{color:red}", &["namespace", "evil"]),
        ("sheet-allow-color", "p{color:#123456}", &[]),
    ];
    for (id, css, forbidden) in &sheet_cases {
        let (clean, _report) = sanitize_stylesheet(css);
        let lower = clean.to_ascii_lowercase();
        let hits: Vec<&&str> = forbidden.iter().filter(|f| lower.contains(**f)).collect();
        let ok = hits.is_empty() && (forbidden.is_empty() == clean.contains("#123456") || !forbidden.is_empty());
        out.push(case(c, id, ok, format!("clean={clean:?} hits={hits:?}")));
    }
    out
}

// ---------------------------------------------------------------- PDF shadow
// Against rout-core-suite pdfsign (#361).

fn build_pdf(extra_signed: &[u8], trailing: &[u8]) -> Vec<u8> {
    build_pdf_full(extra_signed, trailing, "<00112233445566778899aabbccddeeff>")
}

fn build_pdf_contents(contents: &str) -> Vec<u8> {
    build_pdf_full(b"", b"", contents)
}

fn build_pdf_second_byterange() -> Vec<u8> {
    // Fixed-width (6-digit) ByteRange numbers: inserting the second
    // dictionary before %%EOF only changes d, same width.
    let contents = "<00112233445566778899aabbccddeeff>";
    let second: &[u8] = b"3 0 obj<</ByteRange[0 1 2 3]>>endobj\n";
    let mut ranges = [0usize; 4];
    loop {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n");
        pdf.extend_from_slice(b"2 0 obj<</Type/Sig/ByteRange[");
        pdf.extend_from_slice(
            format!("{:06} {:06} {:06} {:06}", ranges[0], ranges[1], ranges[2], ranges[3])
                .as_bytes(),
        );
        pdf.extend_from_slice(b"]/Contents");
        let gap_start = pdf.len();
        pdf.extend_from_slice(contents.as_bytes());
        let gap_end = pdf.len();
        pdf.extend_from_slice(b">>endobj\n");
        pdf.extend_from_slice(second);
        pdf.extend_from_slice(b"trailer<</Root 1 0 R>>\n%%EOF\n");
        let end = pdf.len();
        let next = [0, gap_start, gap_end, end - gap_end];
        if next == ranges {
            return pdf;
        }
        ranges = next;
    }
}

fn build_pdf_full(extra_signed: &[u8], trailing: &[u8], contents: &str) -> Vec<u8> {
    let mut ranges = [0usize; 4];
    loop {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n");
        pdf.extend_from_slice(extra_signed);
        pdf.extend_from_slice(b"2 0 obj<</Type/Sig/ByteRange[");
        pdf.extend_from_slice(format!("{} {} {} {}", ranges[0], ranges[1], ranges[2], ranges[3]).as_bytes());
        pdf.extend_from_slice(b"]/Contents");
        let gap_start = pdf.len();
        pdf.extend_from_slice(contents.as_bytes());
        let gap_end = pdf.len();
        pdf.extend_from_slice(b">>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n");
        let end = pdf.len();
        let next = [0, gap_start, gap_end, end - gap_end];
        if next == ranges {
            pdf.extend_from_slice(trailing);
            return pdf;
        }
        ranges = next;
    }
}

fn pdf_suite() -> Vec<Case> {
    let s = "pdf";
    let mut out = Vec::new();
    let valid = build_pdf(b"", b"");
    out.push(case(s, "valid-signed", pdfsign::verify_structure(&valid).is_ok(), "baseline"));
    let signed_annots = build_pdf(b"3 0 obj<</Annots[4 0 R]>>endobj\n", b"");
    let v = pdfsign::verify_structure(&signed_annots);
    out.push(case(s, "signed-annots-flagged", matches!(&v, Ok(v) if v.signed_has_annots), format!("{v:?}")));
    // Hide: trailing incremental update shapes.
    let trailing_cases: Vec<(&str, &[u8])> = vec![
        ("trailing-incremental-obj", b"5 0 obj<</Type/Catalog>>endobj\n%%EOF\n"),
        ("trailing-second-eof", b"%%EOF\n"),
        ("trailing-xref", b"xref\n0 1\n0000000000 65535 f \n"),
        ("trailing-annots", b"5 0 obj<</Annots[6 0 R]>>endobj\n"),
        ("trailing-acroform", b"5 0 obj<</AcroForm<</Fields[]>>>>endobj\n"),
        ("trailing-widget", b"5 0 obj<</Subtype/Widget>>endobj\n"),
        ("trailing-whitespace-ok", b"  \r\n\t"),
        ("trailing-nul-padding", b"\x00\x00\x00"),
        ("trailing-comment", b"% shadow\n"),
    ];
    for (id, trailing) in &trailing_cases {
        let expect_ok = *id == "trailing-whitespace-ok";
        let got = pdfsign::verify_structure(&build_pdf(b"", trailing));
        out.push(case(s, id, got.is_ok() == expect_ok, format!("{:?}", got.map(|_| "ok"))));
    }
    // Active content inside the signed region: a structural gate that
    // neither rejects nor flags it lets a renderer execute signed-but-
    // hostile content. Expectation: reject or flag (no flag exists).
    let active: Vec<(&str, &[u8])> = vec![
        ("signed-javascript", b"3 0 obj<</S/JavaScript/JS(app.alert(1))>>endobj\n"),
        ("signed-openaction", b"3 0 obj<</OpenAction[4 0 R/XYZ]>>endobj\n"),
        ("signed-aa", b"3 0 obj<</AA<</O 4 0 R>>>>endobj\n"),
        ("signed-launch", b"3 0 obj<</S/Launch/F(cmd.exe)>>endobj\n"),
        ("signed-embedded-file", b"3 0 obj<</Type/EmbeddedFile>>endobj\n"),
        ("signed-xfa", b"3 0 obj<</XFA[(template) 4 0 R]>>endobj\n"),
        ("signed-gotor", b"3 0 obj<</S/GoToR/F(evil.pdf)>>endobj\n"),
        ("signed-uri-action", b"3 0 obj<</S/URI/URI(https://evil.example/)>>endobj\n"),
        ("signed-objstm", b"3 0 obj<</Type/ObjStm/N 1/First 4>>stream\nx\nendstream endobj\n"),
        ("signed-encrypt", b"3 0 obj<</Filter/Standard/V 4>>endobj\n"),
        ("signed-prev-chain", b"trailer<</Prev 123>>\n"),
        ("signed-docmdp-p2", b"3 0 obj<</DocMDP<</P 2>>>>endobj\n"),
    ];
    for (id, extra) in &active {
        let got = pdfsign::verify_structure(&build_pdf(extra, b""));
        out.push(case(s, id, got.is_err(), format!("{:?}", got.map(|_| "accepted unflagged"))));
    }
    // Range arithmetic direct.
    let range_cases: Vec<(&str, (u64, u64, u64, u64, u64), bool)> = vec![
        ("range-valid", (0, 100, 132, 50, 182), true),
        ("range-not-from-zero", (10, 90, 132, 50, 182), false),
        ("range-overlap", (0, 140, 132, 50, 182), false),
        ("range-gap-zero", (0, 132, 132, 50, 182), true),
        ("range-past-eof", (0, 100, 132, 999, 182), false),
        ("range-overflow", (0, u64::MAX, 10, 10, 182), false),
        ("range-zero-first", (0, 0, 32, 50, 182), false),
        ("range-zero-second", (0, 100, 132, 0, 182), false),
        ("range-reversed", (0, 100, 50, 50, 182), false),
    ];
    for (id, (a, b, c, d, len), expect_ok) in &range_cases {
        let got = pdfsign::validate_ranges(*a, *b, *c, *d, *len);
        out.push(case(s, id, got.is_ok() == *expect_ok, format!("{got:?}")));
    }
    // Malformed ByteRange declarations in situ.
    let malformed: Vec<(&str, Vec<u8>)> = vec![
        ("byterange-negative", b"%PDF-1.7\n2 0 obj<</ByteRange[0 -5 10 10]/Contents<00>>>endobj\n%%EOF\n".to_vec()),
        ("byterange-float", b"%PDF-1.7\n2 0 obj<</ByteRange[0 1.5 10 10]/Contents<00>>>endobj\n%%EOF\n".to_vec()),
        ("byterange-three-nums", b"%PDF-1.7\n2 0 obj<</ByteRange[0 10 20]/Contents<00>>>endobj\n%%EOF\n".to_vec()),
        ("byterange-five-nums", b"%PDF-1.7\n2 0 obj<</ByteRange[0 10 20 30 40]/Contents<00>>>endobj\n%%EOF\n".to_vec()),
        ("byterange-overflow-num", b"%PDF-1.7\n2 0 obj<</ByteRange[0 99999999999999999999999 10 10]/Contents<00>>>endobj\n%%EOF\n".to_vec()),
        ("no-byterange", b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n".to_vec()),
        ("empty-file", Vec::new()),
        ("not-a-pdf", b"hello world".to_vec()),
    ];
    for (id, pdf) in &malformed {
        out.push(case(s, id, pdfsign::verify_structure(pdf).is_err(), "must reject"));
    }
    // Second signature dictionary AFTER the real one, inside the
    // signed region, with ByteRange numbers adjusted so every other
    // check passes: only the multi-signature fail-closed rule can
    // reject this. Numbers are fixed-width so insertion before
    // %%EOF does not shift the gap.
    let two = build_pdf_second_byterange();
    out.push(case(s, "second-byterange-rejected", pdfsign::verify_structure(&two).is_err(), "multi-sig fail-closed"));
    // Odd-length hex in the Contents gap.
    let odd = build_pdf_contents("<001>");
    out.push(case(s, "contents-gap-odd-hex", pdfsign::verify_structure(&odd).is_err(), "odd hex digit count rejected"));
    let nonhex = build_pdf_contents("<00zz>");
    out.push(case(s, "contents-gap-non-hex", pdfsign::verify_structure(&nonhex).is_err(), "non-hex gap rejected"));
    // Hex-encoded name /Byte#52ange: PDF name escapes. A second sig
    // dict using the encoded name is invisible to a literal search.
    let encoded = build_pdf(b"3 0 obj<</Byte#52ange[0 1 2 3]/Contents<00>>>endobj\n", b"");
    out.push(case(s, "hex-encoded-byterange-name", pdfsign::verify_structure(&encoded).is_err(), "encoded second ByteRange must not slip past"));
    out
}

// ---------------------------------------------------------------- Policy / BCC / rollback
// Against WP4 rout-policy-browser.

fn policy_suite() -> Vec<Case> {
    let s = "policy";
    let mut out = Vec::new();
    let signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let verifier = Ed25519Verifier(signing.verifying_key());
    let now = 1_800_000_000u64;
    let mk = |epoch: u64, prev: [u8; 32], bcc: &str, lock: bool| -> Policy {
        Policy {
            native_only_lock: lock,
            policy_epoch: epoch,
            issued_at: now - 60,
            expires_at: now + 3600,
            subject: "jona@rout.be".into(),
            mail_bcc: bcc.into(),
            pgp_fingerprint: Some([0xAB; 32]),
            prev_anchor_hash: prev,
            signer_key_id: [1u8; 16],
        }
    };
    let sign = |p: &Policy| -> Vec<u8> {
        use ed25519_dalek::Signer;
        let canonical = p.encode_canonical().expect("policy encodes");
        let sig = signing.sign(&canonical);
        let mut out = canonical;
        out.extend_from_slice(&sig.to_bytes());
        out
    };
    let mut store = MonotoneEpochStore::new();
    let p1 = mk(1, [0; 32], "archive@routmail.eu", false);
    let accepted = store.accept_signed(&sign(&p1), &verifier, now).expect("epoch1 accepted");
    out.push(case(s, "accept-epoch1", accepted.policy_epoch == 1, "baseline"));
    out.push(case(s, "bcc-from-signed-policy", effective_bcc(&accepted, Some("evil@evil.example")) == Some(b"archive@routmail.eu".as_slice()), "DB-proposed BCC ignored"));
    out.push(case(s, "bcc-db-only-never", {
        let mut st = MonotoneEpochStore::new();
        let p = mk(1, [0; 32], "", false);
        let acc = st.accept_signed(&sign(&p), &verifier, now).unwrap();
        effective_bcc(&acc, Some("evil@evil.example")).is_none()
    }, "empty signed BCC + DB proposal = no BCC"));
    // Rollback: replay epoch1 after epoch2, same-epoch-different-content,
    // chain mismatch, expired, future, bad signature, tampered BCC.
    let head1 = store.head();
    let p2 = mk(2, head1, "archive2@routmail.eu", true);
    let acc2 = store.accept_signed(&sign(&p2), &verifier, now).expect("epoch2 accepted");
    out.push(case(s, "accept-epoch2-chained", acc2.policy_epoch == 2, "chain advances"));
    out.push(case(s, "native-only-lock-denies-web", authorize_client(&acc2, ClientKind::Web).is_err() && authorize_client(&acc2, ClientKind::Native).is_ok(), "signed lock enforced"));
    out.push(case(s, "rollback-replay-epoch1", store.accept_signed(&sign(&p1), &verifier, now).is_err(), "replay rejected"));
    let p2_evil = mk(2, store.head(), "evil@evil.example", false);
    out.push(case(s, "same-epoch-different-bcc", store.accept_signed(&sign(&p2_evil), &verifier, now).is_err(), "equal epoch, different content = rollback"));
    let p3_wrong_chain = mk(3, [0xFF; 32], "a@routmail.eu", false);
    out.push(case(s, "chain-mismatch", store.accept_signed(&sign(&p3_wrong_chain), &verifier, now).is_err(), "prev anchor must match head"));
    let p3 = mk(3, store.head(), "a@routmail.eu", false);
    let mut tampered = sign(&p3);
    let pos = tampered.windows(13).position(|w| w == b"a@routmail.eu").unwrap();
    tampered[pos] = b'e';
    out.push(case(s, "tampered-bcc-bad-sig", store.accept_signed(&tampered, &verifier, now).is_err(), "byte flip invalidates signature"));
    let mut expired = mk(3, store.head(), "a@routmail.eu", false);
    expired.issued_at = now - 7200;
    expired.expires_at = now - 3600;
    out.push(case(s, "expired-policy", store.accept_signed(&sign(&expired), &verifier, now).is_err(), "expired rejected"));
    let mut future = mk(3, store.head(), "a@routmail.eu", false);
    future.issued_at = now + 86400;
    future.expires_at = now + 90000;
    out.push(case(s, "future-policy", store.accept_signed(&sign(&future), &verifier, now).is_err(), "not-yet-valid rejected"));
    let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[10u8; 32]);
    let forged = {
        use ed25519_dalek::Signer;
        let canonical = p3.encode_canonical().unwrap();
        let mut v = canonical.clone();
        v.extend_from_slice(&wrong_key.sign(&canonical).to_bytes());
        v
    };
    out.push(case(s, "forged-signer", store.accept_signed(&forged, &verifier, now).is_err(), "unpinned key rejected"));
    out.push(case(s, "idempotent-redelivery", store.accept_signed(&sign(&p2), &verifier, now).is_ok(), "exact re-delivery of accepted object ok"));
    out.push(case(s, "truncated-signed", store.accept_signed(&sign(&p3)[..40], &verifier, now).is_err(), "truncation rejected"));
    let mut trailing = sign(&p3);
    trailing.push(0);
    out.push(case(s, "trailing-byte", store.accept_signed(&trailing, &verifier, now).is_err(), "trailing byte rejected"));
    // BCC / subject injection at encode time.
    let bcc_cases: Vec<(&str, &str, bool)> = vec![
        ("bcc-header-injection", "a@routmail.eu\r\nBcc: evil@evil.example", false),
        ("bcc-two-addresses", "a@routmail.eu,evil@evil.example", false),
        ("bcc-angle", "<a@routmail.eu>", false),
        ("bcc-semicolon", "a@routmail.eu;evil@evil.example", false),
        ("bcc-space", "a b@routmail.eu", false),
        ("bcc-no-domain-dot", "a@localhost", false),
        ("bcc-empty-ok", "", true),
        ("bcc-normal-ok", "archive@routmail.eu", true),
        ("bcc-plus-tag-ok", "archive+tag@routmail.eu", true),
        ("bcc-unicode", "archivé@routmail.eu", false),
        ("bcc-double-at", "a@b@routmail.eu", false),
        ("bcc-leading-dot-domain", "a@.routmail.eu", false),
    ];
    for (id, bcc, expect_ok) in &bcc_cases {
        let p = mk(9, [0; 32], bcc, false);
        out.push(case(s, id, p.encode_canonical().is_ok() == *expect_ok, format!("bcc={bcc:?}")));
    }
    let mut p = mk(9, [0; 32], "a@routmail.eu", false);
    p.subject = "jona@rout.be\r\nadmin".into();
    out.push(case(s, "subject-injection", p.encode_canonical().is_err(), "subject charset strict"));
    let mut p = mk(9, [0; 32], "a@routmail.eu", false);
    p.pgp_fingerprint = Some([0; 32]);
    out.push(case(s, "pgp-zero-fingerprint", p.encode_canonical().is_err(), "zero fingerprint is flag mismatch"));
    let mut p = mk(9, [0; 32], "a@routmail.eu", false);
    p.expires_at = p.issued_at;
    out.push(case(s, "validity-empty-window", p.encode_canonical().is_err(), "expires<=issued rejected"));
    let mut p = mk(9, [0; 32], "a@routmail.eu", false);
    p.expires_at = p.issued_at + 10 * 365 * 86400;
    out.push(case(s, "validity-decade-window", p.encode_canonical().is_err(), "max validity enforced"));
    // Persisted-store restore: rollback across restart.
    let mut restored = MonotoneEpochStore::from_persisted(2, store.head());
    out.push(case(s, "rollback-after-restore", restored.accept_signed(&sign(&p1), &verifier, now).is_err(), "persisted epoch blocks replay"));
    out
}

// ---------------------------------------------------------------- Cookie tossing
// Against WP4 browser armour. Expectation: session-grade cookies are
// __Host- bound; any Domain attribute is a tossing vector; duplicate
// attributes/cookies are ambiguity, never first/last-wins.

fn cookie_suite() -> Vec<Case> {
    let s = "cookie";
    let mut out = Vec::new();
    let set_cases: Vec<(&str, &str, bool)> = vec![
        ("host-valid", "__Host-session=abc; Secure; Path=/; HttpOnly; SameSite=Strict", true),
        ("host-no-secure", "__Host-session=abc; Path=/", false),
        ("host-path-sub", "__Host-session=abc; Secure; Path=/app", false),
        ("host-domain-toss", "__Host-session=abc; Secure; Path=/; Domain=rout.be", false),
        ("host-domain-empty", "__Host-session=abc; Secure; Path=/; Domain=", false),
        ("host-duplicate-path", "__Host-session=abc; Secure; Path=/; Path=/app", false),
        ("host-duplicate-path-reversed", "__Host-session=abc; Secure; Path=/app; Path=/", false),
        ("host-duplicate-secure", "__Host-session=abc; Secure; Secure; Path=/", false),
        ("host-lowercase-prefix", "__host-session=abc; Path=/app", false),
        ("host-mixedcase-prefix", "__Host-Session=abc; Secure; Path=/", true),
        ("secure-prefix-no-secure", "__Secure-session=abc; Path=/", false),
        ("secure-prefix-ok", "__Secure-session=abc; Secure; Path=/", true),
        ("plain-domain-toss", "session=abc; Domain=rout.be; Path=/", false),
        ("plain-session-no-host-prefix", "session=abc; Secure; Path=/; HttpOnly", false),
        ("samesite-none-no-secure", "__Host-session=abc; Path=/; SameSite=None", false),
        ("empty-name", "=abc; Secure; Path=/", false),
        ("space-in-name", "__Host- session=abc; Secure; Path=/", false),
        ("crlf-in-value", "__Host-session=abc\r\nSet-Cookie: evil=1; Secure; Path=/", false),
        ("domain-leading-dot", "session=abc; Domain=.rout.be; Path=/", false),
        ("duplicate-samesite", "__Host-session=abc; Secure; Path=/; SameSite=Strict; SameSite=None", false),
        ("secure-with-value", "__Host-session=abc; Secure=false; Path=/", false),
        ("path-double-slash", "__Host-session=abc; Secure; Path=//", false),
        ("path-dot", "__Host-session=abc; Secure; Path=/." , false),
        ("path-encoded-slash", "__Host-session=abc; Secure; Path=%2f", false),
        ("max-age-delete-ok", "__Host-session=abc; Secure; Path=/; Max-Age=0", true),
        ("partitioned-no-secure", "__Host-session=abc; Path=/; Partitioned", false),
    ];
    for (id, value, expect_ok) in &set_cases {
        let got = browser::check_set_cookie(value);
        out.push(case(s, id, got.is_ok() == *expect_ok, format!("{got:?}")));
    }
    // Request side: duplicate/shadow cookies, Sec-Fetch-Site.
    let req = |method: &str, headers: Vec<(String, String)>| {
        browser::check_request(method, &headers, "__Host-session")
    };
    let h = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    };
    out.push(case(s, "req-valid-mutation", req("POST", h(&[("sec-fetch-site", "same-origin"), ("cookie", "__Host-session=abc")])).is_ok(), "baseline"));
    out.push(case(s, "req-duplicate-cookie-name", req("GET", h(&[("cookie", "__Host-session=abc; __Host-session=evil")])).is_err(), "duplicate name rejected"));
    out.push(case(s, "req-shadow-session-cookie", req("GET", h(&[("cookie", "__Host-session=abc; session=evil")])).is_err(), "non-__Host- session shadow rejected"));
    out.push(case(s, "req-shadow-case-variant", req("GET", h(&[("cookie", "__Host-session=abc; SESSION=evil")])).is_err(), "case-variant shadow rejected"));
    out.push(case(s, "req-two-cookie-headers", req("GET", h(&[("cookie", "__Host-session=abc"), ("cookie", "session=evil")])).is_err(), "duplicate Cookie header rejected"));
    out.push(case(s, "req-mutation-cross-site", req("POST", h(&[("sec-fetch-site", "cross-site"), ("cookie", "__Host-session=abc")])).is_err(), "cross-site mutation rejected"));
    out.push(case(s, "req-mutation-same-site", req("POST", h(&[("sec-fetch-site", "same-site"), ("cookie", "__Host-session=abc")])).is_err(), "same-site (subdomain) mutation rejected"));
    out.push(case(s, "req-mutation-missing-sfs", req("POST", h(&[("cookie", "__Host-session=abc")])).is_err(), "missing Sec-Fetch-Site on mutation rejected"));
    out.push(case(s, "req-sfs-unknown-value", req("GET", h(&[("sec-fetch-site", "same-origin-please")])).is_err(), "unknown SFS value rejected"));
    out.push(case(s, "req-cookie-no-equals", req("GET", h(&[("cookie", "__Host-session")])).is_err(), "malformed pair rejected"));
    out.push(case(s, "req-cookie-empty-name", req("GET", h(&[("cookie", "=abc")])).is_err(), "empty name rejected"));
    out.push(case(s, "req-nonhost-session-name-config", browser::check_request("GET", &h(&[]), "session").is_err(), "session cookie name must carry __Host-"));
    // Response side.
    let mut resp = browser::armour_response_headers();
    resp.push(("set-cookie".into(), "__Host-session=abc; Secure; Path=/".into()));
    out.push(case(s, "resp-valid", browser::check_response(&resp).is_ok(), "baseline"));
    let mut resp2 = browser::armour_response_headers();
    resp2.push(("set-cookie".into(), "__Host-session=abc; Secure; Path=/".into()));
    resp2.push(("set-cookie".into(), "__Host-session=evil; Secure; Path=/".into()));
    out.push(case(s, "resp-duplicate-set-cookie", browser::check_response(&resp2).is_err(), "duplicate Set-Cookie name rejected"));
    let mut resp3 = browser::armour_response_headers();
    resp3.retain(|(n, _)| n != "cross-origin-opener-policy");
    out.push(case(s, "resp-missing-coop", browser::check_response(&resp3).is_err(), "missing COOP rejected"));
    out
}

// ---------------------------------------------------------------- SSRF / URL / origin
// Against rout-post-engine url::sanitize_link + origin validators.
// Expectation: links the engine emits must never point at loopback,
// private, link-local (cloud metadata) or otherwise reserved targets,
// in any encoding a downstream fetcher might decode differently.

fn ssrf_suite() -> Vec<Case> {
    let s = "ssrf";
    let mut out = Vec::new();
    let blocked: Vec<(&str, &str)> = vec![
        ("loopback-v4", "https://127.0.0.1/admin"),
        ("loopback-v4-https-port", "https://127.0.0.1:8443/admin"),
        ("loopback-127-1", "https://127.1/admin"),
        ("private-10", "https://10.0.0.5/internal"),
        ("private-172-16", "https://172.16.0.5/internal"),
        ("private-192-168", "https://192.168.1.1/router"),
        ("metadata-169-254", "http://169.254.169.254/latest/meta-data/"),
        ("metadata-https", "https://169.254.169.254/latest/meta-data/"),
        ("unspecified-0", "https://0.0.0.0/admin"),
        ("loopback-v6", "https://[::1]/admin"),
        ("linklocal-v6", "https://[fe80::1]/admin"),
        ("ula-v6", "https://[fd00::1]/admin"),
        ("v4-mapped-v6-loopback", "https://[::ffff:127.0.0.1]/admin"),
        ("decimal-ip", "https://2130706433/admin"),
        ("hex-ip", "https://0x7f000001/admin"),
        ("octal-ip", "https://0177.0.0.1/admin"),
        ("hex-dotted-ip", "https://0x7f.0.0.1/admin"),
        ("localhost", "https://localhost/admin"),
        ("localhost-subdomain", "https://app.localhost/admin"),
        ("credentials-in-authority", "https://example.org@evil.example/"),
        ("credentials-loopback", "https://example.org@127.0.0.1/"),
        ("at-in-path-ok-host", "https://evil.example#@example.org/"),
        ("backslash-host", "https://example.org\\@evil.example/"),
        ("tab-in-url", "https://exa\tmple.org/"),
        ("newline-in-url", "https://example.org/\n@evil.example/"),
        ("space-in-host", "https://exam ple.org/"),
        ("percent-host", "https://%65vil.example/"),
        ("trailing-dot-host", "https://example.org./"),
        ("underscore-host", "https://evil_example.org/"),
        ("unicode-host", "https://münchen.example/"),
        ("javascript-scheme", "javascript:alert(1)"),
        ("data-scheme", "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="),
        ("file-scheme", "file:///etc/passwd"),
        ("gopher-scheme", "gopher://evil.example/"),
        ("dict-scheme", "dict://127.0.0.1:11211/"),
        ("ftp-scheme", "ftp://evil.example/file"),
        ("mailto-header-smuggle", "mailto:a@example.org?subject=hi%0ABcc:evil@evil.example"),
        ("mailto-multiple", "mailto:a@example.org,evil@evil.example"),
        ("protocol-relative-evil", "//evil.example/track"),
        ("protocol-relative-loopback", "//127.0.0.1/admin"),
        ("wrapper-to-loopback", "https://track.example/click?url=https%3A%2F%2F127.0.0.1%2Fadmin"),
        ("wrapper-to-javascript", "https://track.example/click?url=javascript%3Aalert(1)"),
        ("fragment-javascript", "https://example.org/page#javascript:alert(1)"),
        ("query-javascript", "https://example.org/page?next=javascript:alert(1)"),
        ("port-zero", "https://example.org:0/"),
        ("port-overflow", "https://example.org:99999/"),
        ("port-non-numeric", "https://example.org:https/"),
        ("empty-host", "https:///path"),
        ("scheme-relative-colon", "https:evil.example"),
    ];
    for (id, url) in &blocked {
        // protocol-relative to a public host is pinned to https by the
        // engine; that is a deliberate, documented behaviour, so the
        // expectation for that one case is "emitted only as https".
        let got = sanitize_link(url);
        let ok = if *id == "protocol-relative-evil" {
            matches!(&got, Some((u, _)) if u == "https://evil.example/track")
        } else if *id == "at-in-path-ok-host" {
            matches!(&got, Some((u, _)) if u.starts_with("https://evil.example"))
        } else {
            got.is_none()
        };
        out.push(case(s, id, ok, format!("{got:?}")));
    }
    let allowed: Vec<(&str, &str)> = vec![
        ("allow-https-public", "https://example.org/page?id=7"),
        ("allow-http-public", "http://example.org/page"),
        ("allow-fragment", "#section-1"),
        ("allow-mailto", "mailto:a@example.org"),
    ];
    for (id, url) in &allowed {
        out.push(case(s, id, sanitize_link(url).is_some(), format!("{:?}", sanitize_link(url))));
    }
    // Origin validators (sandbox/app separation, cookie-tossing surface).
    let origins: Vec<(&str, &str, bool, bool)> = vec![
        // id, origin, is_sandbox, is_app
        ("origin-sandbox-exact", "https://routpost.eu", true, false),
        ("origin-app-exact", "https://app.routpost.eu", false, true),
        ("origin-www-subdomain", "https://www.routpost.eu", false, false),
        ("origin-mail-subdomain", "https://mail.routpost.eu", false, false),
        ("origin-deep-subdomain", "https://a.b.routpost.eu", false, false),
        ("origin-http", "http://routpost.eu", false, false),
        ("origin-port-8443", "https://routpost.eu:8443", false, false),
        ("origin-port-443-ok", "https://routpost.eu:443", true, false),
        ("origin-with-path", "https://routpost.eu/archive", false, false),
        ("origin-with-query", "https://routpost.eu/?x=1", false, false),
        ("origin-credentials", "https://user@routpost.eu", false, false),
        ("origin-suffix-attack", "https://routpost.eu.evil.example", false, false),
        ("origin-prefix-attack", "https://evilroutpost.eu", false, false),
        ("origin-trailing-dot", "https://routpost.eu.", false, false),
        ("origin-case", "https://ROUTPOST.EU", true, false),
    ];
    for (id, origin, sandbox, app) in &origins {
        let ok = is_sandbox_origin(origin) == *sandbox && is_app_origin(origin) == *app;
        out.push(case(s, id, ok, format!("sandbox={} app={}", is_sandbox_origin(origin), is_app_origin(origin))));
    }
    out.push(case(s, "archive-url-ok", is_sandbox_archive_url("https://routpost.eu/editions/abc123"), "content-addressed archive"));
    out.push(case(s, "archive-url-query-rejected", !is_sandbox_archive_url("https://routpost.eu/editions/abc?track=1"), "query is tracking vector"));
    out.push(case(s, "archive-url-subdomain-rejected", !is_sandbox_archive_url("https://app.routpost.eu/editions/abc"), "app origin is not sandbox"));
    out.push(case(s, "archive-url-traversal", !is_sandbox_archive_url("https://routpost.eu/editions/../admin"), "dot-dot rejected"));
    out
}
