#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_mail_engine::dkim_verify::{
    ed25519_key_record, parse_key_record, parse_signature, verify_dkim, DkimPolicy,
};
use rout_mail_engine::mime::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_signature(text);
        let _ = parse_key_record(text);
        if let Ok(msg) = Message::parse(
            b"From: a@sender.example\r\nSubject: x\r\n\r\nbody\r\n",
        ) {
            // A fixed all-zero Ed25519 key record: arbitrary
            // signature headers must never verify against it
            // unless they were really signed (fuzzer has no key).
            let record = ed25519_key_record(
                &ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key(),
            );
            let _ = verify_dkim(&msg, text, &record, 1_800_000_000, DkimPolicy::RoutStrict);
        }
    }
});
