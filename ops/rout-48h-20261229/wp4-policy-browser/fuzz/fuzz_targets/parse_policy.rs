#![no_main]
//! Fuzz target: canonical parser must never panic on arbitrary input,
//! and a successful parse must re-encode deterministically via field caps.
//! ROUT / Delplanche.
use libfuzzer_sys::fuzz_target;
use rout_policy_browser::policy::{parse_canonical, MAX_BCC_LEN, MAX_SUBJECT_LEN};

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = parse_canonical(data) {
        assert!(p.subject.len() <= MAX_SUBJECT_LEN);
        assert!(p.mail_bcc.len() <= MAX_BCC_LEN);
        assert_eq!(p.canonical.len(), data.len());
    }
});
