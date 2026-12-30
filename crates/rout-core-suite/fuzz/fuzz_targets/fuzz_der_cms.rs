#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::cms::{parse_signed_data, parse_tst_info, verify_detached};
use rout_core_suite::der;

// Invariants: strict DER / CMS / TSTInfo parsing never panics;
// anything that parses as SignedData has bounded signers/certs
// and verify_detached against a zero digest never succeeds
// unless the structure is fully self-consistent (it cannot be
// with a zero digest unless messageDigest is also zero, in
// which case ESS binding must still hold).
fuzz_target!(|data: &[u8]| {
    if let Ok(node) = der::parse_one(data) {
        assert_eq!(node.full.len(), data.len());
        if node.constructed {
            let _ = node.children();
        }
    }
    if let Ok(sd) = parse_signed_data(data) {
        assert!(!sd.signers.is_empty());
        assert!(sd.signers.len() <= rout_core_suite::cms::MAX_SIGNERS);
        assert!(sd.certificates.len() <= rout_core_suite::cms::MAX_CERTIFICATES);
        if let Ok(v) = verify_detached(&sd, &[0u8; 32]) {
            assert_eq!(v.signed_bytes[0], 0x31);
            assert!(v.signer_cert_index < sd.certificates.len());
        }
    }
    let _ = parse_tst_info(data);
});
