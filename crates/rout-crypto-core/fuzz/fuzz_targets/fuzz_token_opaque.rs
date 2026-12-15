//! Differential/invariant fuzz: base64url codec, session-token
//! stored form, OPAQUE wire shapes and e-mail normalisation.
//! Round-trips must hold, stored-form recognition must be exact,
//! and normalisation must be idempotent.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::hash::{base64url_decode, base64url_encode};
use rout_crypto_core::opaque::{normalize_email, OpaqueMessage};
use rout_crypto_core::token_mint::{
    hash_session_token, is_stored_session_token, mint_session_token, stored_session_token,
};

fuzz_target!(|data: &[u8]| {
    // Codec round-trip on arbitrary bytes (bounded).
    let bounded = &data[..data.len().min(512)];
    let encoded = base64url_encode(bounded);
    assert_eq!(base64url_decode(&encoded).as_deref(), Some(bounded));
    // Canonical form: re-encoding a decoded value is a fixed point.
    if let Ok(text) = core::str::from_utf8(data) {
        if let Some(decoded) = base64url_decode(text) {
            assert_eq!(base64url_encode(&decoded), text);
        }
        // Stored form: hashing always lands in stored shape, and
        // stored_session_token is idempotent.
        let stored = hash_session_token(text.as_bytes());
        assert!(is_stored_session_token(&stored));
        assert_eq!(stored_session_token(&stored), stored);
        assert_eq!(
            stored_session_token(text),
            if is_stored_session_token(text) {
                text.to_string()
            } else {
                stored.clone()
            }
        );
        if let Some(normalised) = normalize_email(text) {
            assert_eq!(normalize_email(&normalised).as_deref(), Some(normalised.as_str()));
            assert_eq!(normalised, normalised.to_ascii_lowercase());
        }
    }
    // Session mint: success means exactly 32 alphabet chars and
    // consumed bytes cover every emitted char.
    if let Ok((token, consumed)) = mint_session_token(data) {
        assert_eq!(token.len(), 32);
        assert!(consumed >= 32 && consumed <= data.len());
        assert!(token
            .expose()
            .iter()
            .all(|c| c.is_ascii_alphanumeric()));
    }
    // Wire shapes are exact-length only.
    for message in [
        OpaqueMessage::Ke1,
        OpaqueMessage::Ke2,
        OpaqueMessage::Ke3,
        OpaqueMessage::RegistrationUpload,
    ] {
        assert_eq!(message.accepts(data), data.len() == message.byte_len());
    }
});
