#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_mail_engine::smtp::{Event, SmtpSession};

fuzz_target!(|data: &[u8]| {
    // Whole-buffer and byte-at-a-time must agree on message count:
    // chunk boundaries are not a smuggling channel.
    let mut a = SmtpSession::new(8192);
    let msgs_a = a
        .feed(data)
        .iter()
        .filter(|e| matches!(e, Event::Message { .. }))
        .count();
    let mut b = SmtpSession::new(8192);
    let mut msgs_b = 0;
    for byte in data {
        msgs_b += b
            .feed(&[*byte])
            .iter()
            .filter(|e| matches!(e, Event::Message { .. }))
            .count();
    }
    assert_eq!(msgs_a, msgs_b);
});
