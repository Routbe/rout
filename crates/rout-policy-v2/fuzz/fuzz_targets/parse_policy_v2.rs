//! Fuzz: canonical parser, COSE envelope parser, C2SP checkpoint parser.
//! None may panic on arbitrary input. ROUT / Delplanche.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = rout_policy_v2::policy::parse_canonical(data);
    let _ = rout_policy_v2::cose::parse_cose_key(data);
    let _ = rout_policy_v2::checkpoint::parse_c2sp_checkpoint(data);
});
