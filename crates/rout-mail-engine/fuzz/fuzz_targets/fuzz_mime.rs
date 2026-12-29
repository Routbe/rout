#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_mail_engine::mime::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = Message::parse(data) {
        // Accepted input round-trips byte-exactly.
        assert_eq!(msg.serialise().as_slice(), data);
    }
});
