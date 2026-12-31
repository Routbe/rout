#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_enclave_leg2::parse_anything_no_panic;

fuzz_target!(|data: &[u8]| {
    parse_anything_no_panic(data);
    // Structured prefixes reach deeper parser states than pure garbage.
    if data.len() > 8 {
        let mut tpm = data.to_vec();
        tpm[0..4].copy_from_slice(&rout_enclave_leg2::TPM_GENERATED_VALUE.to_be_bytes());
        tpm[4..6].copy_from_slice(&rout_enclave_leg2::TPM_ST_ATTEST_QUOTE.to_be_bytes());
        parse_anything_no_panic(&tpm);
    }
});
