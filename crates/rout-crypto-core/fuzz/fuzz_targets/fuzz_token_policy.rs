//! Differential fuzz: valid_access_claims vs an independent reference
//! transcription of the TS `validAccessClaims` rules.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::token::{valid_access_claims, AccessClaims};

fn reference(c: &AccessClaims, issuer: &str, now: i64) -> bool {
    // Independent transcription, deliberately structured differently.
    if c.iss != issuer {
        return false;
    }
    if c.token_use != "access" {
        return false;
    }
    if c.sub.is_empty() {
        return false;
    }
    let aud_ok = !c.aud.is_empty() && c.aud.iter().filter(|a| a.is_empty()).count() == 0;
    if !aud_ok {
        return false;
    }
    c.exp > now && c.iat <= now
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 24 {
        return;
    }
    let pick = |i: usize, options: &[&str]| options[(data[i] as usize) % options.len()].to_string();
    let i64_at = |i: usize| i64::from_le_bytes(data[i..i + 8].try_into().unwrap()) % 4_000_000_000;
    let claims = AccessClaims {
        iss: pick(0, &["https://rout.be", "https://evil.example", ""]),
        token_use: pick(1, &["access", "id", "refresh", ""]),
        sub: pick(2, &["pairwise-1", "", "x"]),
        aud: match data[3] % 4 {
            0 => vec![],
            1 => vec!["app".to_string()],
            2 => vec!["".to_string()],
            _ => vec!["a".to_string(), "b".to_string()],
        },
        scope: pick(4, &["openid", ""]),
        exp: i64_at(8),
        iat: i64_at(16),
    };
    let now = (data[5] as i64) * 10_000;
    assert_eq!(
        valid_access_claims(&claims, "https://rout.be", now),
        reference(&claims, "https://rout.be", now)
    );
});
