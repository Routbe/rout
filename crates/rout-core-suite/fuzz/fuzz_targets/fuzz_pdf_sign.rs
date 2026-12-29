#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::pdfsign::verify_structure;

// Invariant: never panic; an accepted document's signed ranges
// really do cover the file except the contents gap.
fuzz_target!(|data: &[u8]| {
    if let Ok(v) = verify_structure(data) {
        assert_eq!(v.signed_ranges[0].0, 0);
        assert_eq!(v.signed_ranges[0].1, v.contents_gap.0);
        assert_eq!(
            v.signed_ranges[1].0,
            v.contents_gap.0 + v.contents_gap.1
        );
        assert!(v.signed_ranges[1].0 + v.signed_ranges[1].1 <= data.len());
        let gap = &data[v.contents_gap.0..v.contents_gap.0 + v.contents_gap.1];
        assert_eq!(gap[0], b'<');
        assert_eq!(gap[gap.len() - 1], b'>');
    }
});
