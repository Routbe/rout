//! Kani harnesses (compiled only under `cargo kani`). ROUT / Delplanche.
use crate::policy::{parse_canonical, MAX_BCC_LEN, MAX_SUBJECT_LEN};

/// Parser never panics on arbitrary bounded input, and any successful
/// parse respects the length caps.
#[kani::proof]
fn parse_never_panics_bounded() {
    let buf: [u8; 64] = kani::any();
    if let Ok(p) = parse_canonical(&buf) {
        assert!(p.subject.len() <= MAX_SUBJECT_LEN);
        assert!(p.mail_bcc.len() <= MAX_BCC_LEN);
        assert_eq!(p.canonical.len(), buf.len());
    }
}

/// A buffer with valid magic/version but a reserved flag bit is always
/// rejected, whatever the remaining bytes are.
#[kani::proof]
#[kani::unwind(20)]
fn reserved_flags_always_rejected() {
    let mut buf: [u8; 10] = kani::any();
    buf[..8].copy_from_slice(b"ROUTPOL1");
    buf[8] = 1;
    buf[9] |= 0x40; // reserved bit
    assert!(parse_canonical(&buf).is_err());
}
