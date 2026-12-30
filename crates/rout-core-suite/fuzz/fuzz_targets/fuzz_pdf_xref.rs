#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::pdfxref::{parse_document, Limits, DEFAULT_LIMITS};

// Invariants: xref table/stream + object-stream parsing never
// panics under tight limits; a parsed document's snapshots line
// up with revisions, unaccounted spans lie inside the file, and
// the catalog root resolves.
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
        assert_eq!(doc.snapshots.len(), doc.revisions.len());
        assert!(!doc.revisions.is_empty());
        for &(a, b) in &doc.unaccounted {
            assert!(a < b && b <= data.len());
        }
        let root = doc.root_ref().expect("parsed doc has root");
        assert!(doc.resolve(root).is_some());
        for obj in doc.latest().values() {
            if matches!(obj.object, rout_core_suite::pdfxref::Object::Stream { .. }) {
                let _ = doc.decode_stream(&obj.object);
            }
        }
    }
});
