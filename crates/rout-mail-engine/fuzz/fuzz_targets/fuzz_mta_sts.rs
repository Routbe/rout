#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_mail_engine::transport::{
    evaluate_mta_sts, parse_mta_sts_policy, parse_mta_sts_txt, parse_tlsa,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(policy) = parse_mta_sts_policy(text) {
            let _ = evaluate_mta_sts(&policy, "mail.routmail.eu");
            assert!(policy.max_age <= 31_557_600);
        }
        let _ = parse_mta_sts_txt(text);
        let _ = parse_tlsa(text);
    }
});
