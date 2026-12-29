#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::ledger::{unpad, DeliveryRing, Header};

// Invariants: header decode / unpad / ring insert never panic on
// arbitrary bytes; accepted headers are canonical PADME buckets.
fuzz_target!(|data: &[u8]| {
    if let Ok(h) = Header::decode(data) {
        assert_eq!(
            rout_core_suite::ledger::padme(h.bucket as usize),
            h.bucket as usize
        );
        let _ = unpad(data, h.bucket);
    }
    let mut ring = DeliveryRing::new(100);
    let _ = ring.insert(data.to_vec());
    ring.advance(101);
});
