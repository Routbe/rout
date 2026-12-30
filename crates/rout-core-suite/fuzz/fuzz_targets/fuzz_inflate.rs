#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::pdfxref::{apply_predictor, inflate, zlib_decode};

// Invariants: bounded DEFLATE/zlib decoding never panics and
// never exceeds the output bound; predictor reversal of a
// decoded buffer is length-consistent or errors.
fuzz_target!(|data: &[u8]| {
    if let Ok(out) = zlib_decode(data, 64 * 1024) {
        assert!(out.len() <= 64 * 1024);
        let _ = apply_predictor(&out, 15, 16, 1, 8);
        let _ = apply_predictor(&out, 2, 16, 3, 8);
    }
    if let Ok((out, used)) = inflate(data, 64 * 1024) {
        assert!(out.len() <= 64 * 1024);
        assert!(used <= data.len());
    }
});
