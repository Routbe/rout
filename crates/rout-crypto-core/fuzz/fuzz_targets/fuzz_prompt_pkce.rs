//! Differential fuzz: prompt/max_age/PKCE parsers vs references, plus
//! totality (never panics on arbitrary UTF-8).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::pkce::valid_pkce_value;
use rout_crypto_core::token::{parse_max_age, parse_oidc_prompt, Prompt};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = core::str::from_utf8(data) else {
        return;
    };
    // PKCE reference.
    let reference = (43..=128).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c));
    assert_eq!(valid_pkce_value(s), reference);

    // max_age: accepted implies digits-only and within safe integer.
    if let Ok(Some(v)) = parse_max_age(Some(s)) {
        assert!(s.bytes().all(|b| b.is_ascii_digit()));
        assert!(v <= (1u64 << 53) - 1);
        assert_eq!(s.parse::<u64>().unwrap(), v);
    }

    // prompt: accepted implies known values, no duplicates, none alone.
    if let Ok(values) = parse_oidc_prompt(Some(s)) {
        for (i, v) in values.iter().enumerate() {
            assert!(!values[..i].contains(v));
        }
        if values.contains(&Prompt::None) {
            assert_eq!(values.len(), 1);
        }
    }
});
