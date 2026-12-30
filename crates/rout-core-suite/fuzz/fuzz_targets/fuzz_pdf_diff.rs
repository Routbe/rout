#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::pdfdiff::{analyze, verify_post_signature, Policy};
use rout_core_suite::pdfxref::{parse_document, Limits, DEFAULT_LIMITS};

// Invariants: incremental diff/classification never panics;
// transitions count is revisions-1; Strict policy allows a
// document only when AllowDss does.
fuzz_target!(|data: &[u8]| {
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
        let strict = verify_post_signature(&doc, 0, Policy::Strict);
        let dss = verify_post_signature(&doc, 0, Policy::AllowDss);
        if strict.is_ok() {
            assert!(dss.is_ok());
        }
    }
});
