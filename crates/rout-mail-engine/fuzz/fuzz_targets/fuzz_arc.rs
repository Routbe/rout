#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_mail_engine::arc_chain::{validate_arc, ChainStatus};
use rout_mail_engine::dkim_verify::ed25519_key_record;
use rout_mail_engine::mime::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = Message::parse(data) {
        let record = ed25519_key_record(
            &ed25519_dalek::SigningKey::from_bytes(&[4u8; 32]).verifying_key(),
        );
        let lookup = |_d: &str, _s: &str| Some(record.clone());
        let v = validate_arc(&msg, &lookup);
        if v.status == ChainStatus::Pass {
            assert!(v.instances >= 1 && v.instances <= 50);
            assert!(v.failing_instance.is_none());
        }
    }
});
