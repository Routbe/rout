#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::pdfdiff::{analyze, verify_post_signature, Policy};
use rout_core_suite::pdfsign::verify_structure;
use rout_core_suite::pdfxref::{parse_document, Limits, DEFAULT_LIMITS};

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
    // Tier-S: the same input through the real xref parser and
    // the incremental diff classifier (bounded limits).
    let limits = Limits {
        max_file_len: 256 * 1024,
        max_objects: 4096,
        max_revisions: 8,
        max_decoded_stream: 256 * 1024,
        max_total_decoded: 1024 * 1024,
        ..DEFAULT_LIMITS
    };
    if let Ok(doc) = parse_document(data, limits) {
        let report = analyze(&doc);
        assert_eq!(report.transitions.len(), doc.revisions.len() - 1);
        let _ = verify_post_signature(&doc, 0, Policy::AllowDss);
    }
});
