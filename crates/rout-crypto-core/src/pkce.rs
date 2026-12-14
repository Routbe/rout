//! PKCE (RFC 7636) shape validation + redirect URI exact match.
//!
//! Verifier/challenge: 43..=128 chars from the unreserved set
//! `A-Z a-z 0-9 - . _ ~`. The S256 transform itself (SHA-256) stays
//! with the caller; [`challenge_matches`] compares the computed
//! challenge constant-time. Redirect URIs compare byte-for-byte with
//! no decoding/trimming/case folding, mirroring
//! `src/lib/oauth/redirect-match.ts`.

/// Whether `value` is a well-formed PKCE verifier or S256 challenge.
pub fn valid_pkce_value(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Constant-time check that the caller-computed S256 challenge equals
/// the presented challenge. Both must be well-formed first.
pub fn challenge_matches(computed_challenge: &str, presented_challenge: &str) -> bool {
    valid_pkce_value(computed_challenge)
        && valid_pkce_value(presented_challenge)
        && crate::ct_eq(
            computed_challenge.as_bytes(),
            presented_challenge.as_bytes(),
        )
}

/// Byte-for-byte redirect URI match against the registered set.
/// No normalization of any kind — a non-exact URI is a refusal.
pub fn redirect_uri_registered(presented: &str, registered: &[&str]) -> bool {
    registered
        .iter()
        .any(|candidate| crate::ct_eq(presented.as_bytes(), candidate.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_shape() {
        let ok = "a".repeat(43);
        assert!(valid_pkce_value(&ok));
        assert!(!valid_pkce_value(&"a".repeat(42)));
        assert!(!valid_pkce_value(&"a".repeat(129)));
        let mut bad = "a".repeat(42);
        bad.push('+');
        assert!(!valid_pkce_value(&bad));
        assert!(challenge_matches(&ok, &ok));
        assert!(!challenge_matches(&ok, &"b".repeat(43)));
    }

    #[test]
    fn redirect_exact_only() {
        let registered = ["https://app.example/callback"];
        assert!(redirect_uri_registered(
            "https://app.example/callback",
            &registered
        ));
        assert!(!redirect_uri_registered(
            "https://app.example/callback/",
            &registered
        ));
        assert!(!redirect_uri_registered(
            "https://APP.example/callback",
            &registered
        ));
        assert!(!redirect_uri_registered(
            "https://app.example/callback?x=1",
            &registered
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(50)]
    fn pkce_length_bounds_hold() {
        let bytes: [u8; 48] = kani::any();
        if let Ok(s) = core::str::from_utf8(&bytes) {
            if valid_pkce_value(s) {
                assert!((43..=128).contains(&s.len()));
            }
        }
    }
}
