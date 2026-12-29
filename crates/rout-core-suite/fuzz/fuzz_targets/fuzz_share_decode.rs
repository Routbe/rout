#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::encoding::{decode_share, encode_share};

// Invariant: never panic; anything that decodes re-encodes to a
// text that decodes to the same share (canonical form).
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(decoded) = decode_share(text) {
            let re = encode_share(&decoded.share, decoded.k, decoded.n).unwrap();
            let again = decode_share(&re).unwrap();
            assert_eq!(again, decoded);
        }
    }
});
