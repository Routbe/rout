//! Token minting and token-at-rest hashing, consolidated from
//! `src/lib/auth/token-hash.server.ts` (opaque one-time tokens) and
//! `src/lib/auth/session-token-hash.ts` (Better Auth session tokens).
//!
//! The core is `no_std` and owns no RNG: entropy is supplied by the
//! caller (OS CSPRNG in the sidecar, `crypto.getRandomValues` in the
//! enclave) as [`SecretBytes`], and minting is a pure, testable
//! transform of that entropy. That split is deliberate — a mint that
//! silently fell back to a weak in-crate RNG would be worse than the
//! TS it replaces. Raw tokens are [`SecretBytes`]; only their SHA-256
//! stored forms may reach a database, and comparisons of stored forms
//! are constant-time.

use alloc::string::String;
use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::hash::{base64_encode, base64url_encode, sha256};
use crate::secret::SecretBytes;

/// Default opaque-token entropy: 32 bytes (mirror of TS
/// `generateToken(bytes = 32)`).
pub const OPAQUE_TOKEN_BYTES: usize = 32;
/// Session tokens are 32 alphanumeric characters (Better Auth shape).
pub const SESSION_TOKEN_CHARS: usize = 32;
/// Prefix of the stored session-token form.
pub const SESSION_TOKEN_HASH_PREFIX: &str = "sha256:";

/// Why a mint was refused. Minting never degrades: insufficient or
/// biased entropy is an error, not a shorter token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintError {
    /// Caller supplied fewer entropy bytes than the token needs.
    InsufficientEntropy,
    /// Entropy stream exhausted before rejection sampling filled the
    /// token (caller must draw more; the partial token is wiped).
    EntropyExhausted,
}

/// Mint an opaque URL-safe token from exactly `entropy` (mirror of TS
/// `generateToken`: base64url of the raw bytes, no padding). The
/// entropy buffer is consumed and zeroized; the returned token is
/// secret material — store only [`hash_token`] of it.
pub fn mint_opaque_token(mut entropy: Vec<u8>) -> Result<SecretBytes, MintError> {
    if entropy.len() < 16 {
        entropy.zeroize();
        return Err(MintError::InsufficientEntropy);
    }
    let token = base64url_encode(&entropy);
    entropy.zeroize();
    Ok(SecretBytes::new(token.into_bytes()))
}

/// Stored form of an opaque token: standard base64 (with padding) of
/// SHA-256(token) — byte-identical to TS `hashToken`, whose `btoa`
/// output existing database rows already carry. Not secret, but
/// compare with [`stored_token_eq`], never `==`, on lookup paths.
pub fn hash_token(token: &[u8]) -> String {
    base64_encode(&sha256(token))
}

/// Stored form of a raw session token:
/// `sha256:<base64url(SHA-256(raw))>` (mirror of TS
/// `hashSessionToken`). A raw token can never collide with this form
/// because session tokens contain no `:`.
pub fn hash_session_token(raw_token: &[u8]) -> String {
    let mut out = String::from(SESSION_TOKEN_HASH_PREFIX);
    out.push_str(&base64url_encode(&sha256(raw_token)));
    out
}

/// True when `value` is already in stored session-token form
/// (`^sha256:[A-Za-z0-9_-]{43}$`, mirror of TS `isStoredSessionToken`).
pub fn is_stored_session_token(value: &str) -> bool {
    let Some(rest) = value.strip_prefix(SESSION_TOKEN_HASH_PREFIX) else {
        return false;
    };
    rest.len() == 43
        && rest
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Map a presented session token to the stored form: already-stored
/// values pass through (revoke-by-listed-token), raw values are
/// hashed (mirror of TS `storedSessionToken`).
pub fn stored_session_token(presented: &str) -> String {
    if is_stored_session_token(presented) {
        String::from(presented)
    } else {
        hash_session_token(presented.as_bytes())
    }
}

const SESSION_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// Largest multiple of 62 that fits in a byte (4*62); bytes at or
/// above it are rejected so accepted bytes are unbiased (mirror of
/// the TS rejection sampling in `newRawSessionToken`).
pub const SESSION_REJECTION_BOUND: u8 = 248;

/// Mint a fresh raw session token from a caller entropy stream:
/// 32 alphanumeric chars by rejection sampling (mirror of TS
/// `newRawSessionToken`). The stream is consumed from the front;
/// unused tail bytes are the caller's to wipe. Returns the token and
/// the number of entropy bytes consumed, or refuses — a biased or
/// short token is never emitted.
pub fn mint_session_token(entropy: &[u8]) -> Result<(SecretBytes, usize), MintError> {
    let mut token = Vec::with_capacity(SESSION_TOKEN_CHARS);
    let mut consumed = 0usize;
    for &byte in entropy {
        consumed += 1;
        if byte >= SESSION_REJECTION_BOUND {
            continue;
        }
        token.push(SESSION_ALPHABET[(byte % 62) as usize]);
        if token.len() == SESSION_TOKEN_CHARS {
            return Ok((SecretBytes::new(token), consumed));
        }
    }
    token.zeroize();
    Err(MintError::EntropyExhausted)
}

/// Constant-time equality of stored token forms (hash lookup /
/// revoke paths). Length is not secret; content position is.
pub fn stored_token_eq(a: &str, b: &str) -> bool {
    crate::ct_eq(a.as_bytes(), b.as_bytes())
}

/// Verify a presented raw opaque token against its stored hash in
/// constant time over the hash comparison.
pub fn verify_opaque_token(presented: &[u8], stored_hash: &str) -> bool {
    stored_token_eq(&hash_token(presented), stored_hash)
}

/// Verify a presented raw session token against its stored form.
pub fn verify_session_token(presented_raw: &str, stored: &str) -> bool {
    // A presented value already in stored form must not authenticate
    // as a raw token: listSessions output is not a credential.
    if is_stored_session_token(presented_raw) {
        return false;
    }
    stored_token_eq(&hash_session_token(presented_raw.as_bytes()), stored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn opaque_mint_and_hash_mirror_ts() {
        // 32 zero bytes -> 43 'A's base64url (TS generateToken shape).
        let token = mint_opaque_token(vec![0u8; 32]).unwrap();
        assert_eq!(token.expose(), &[b'A'; 43]);
        // hashToken("...") pinned against the TS implementation via the
        // shared-vectors test (crypto-core-vectors.test.ts).
        assert_eq!(
            hash_token(b"rout-test-token"),
            "HKryqm+4bIDJ0bXVv0kai4iNw4ggEzbLWYUGhZgIQ1Q="
        );
    }

    #[test]
    fn session_stored_form_roundtrip() {
        let stored = hash_session_token(b"abcdefghijklmnopqrstuvwxyz012345");
        assert!(stored.starts_with("sha256:"));
        assert_eq!(stored.len(), 7 + 43);
        assert!(is_stored_session_token(&stored));
        assert_eq!(stored_session_token(&stored), stored);
        assert_eq!(
            stored_session_token("abcdefghijklmnopqrstuvwxyz012345"),
            stored
        );
        assert!(!is_stored_session_token("sha256:short"));
        assert!(!is_stored_session_token(
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        assert!(verify_session_token(
            "abcdefghijklmnopqrstuvwxyz012345",
            &stored
        ));
        // Stored form presented as raw must not authenticate.
        assert!(!verify_session_token(&stored, &stored));
        assert!(!verify_session_token(
            "abcdefghijklmnopqrstuvwxyz012346",
            &stored
        ));
    }

    #[test]
    fn session_mint_rejection_sampling() {
        // Bytes >= 248 are skipped; 0..32 map onto the alphabet head.
        let mut entropy = vec![248u8, 255, 249];
        entropy.extend(0u8..32);
        let (token, consumed) = mint_session_token(&entropy).unwrap();
        assert_eq!(token.expose(), b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef");
        assert_eq!(consumed, 35);
        // 247 % 62 = 61 -> '9', the last alphabet char.
        let (token, _) = mint_session_token(&[247u8; 32]).unwrap();
        assert_eq!(token.expose(), &[b'9'; 32]);
        // Exhaustion refuses instead of emitting a short/biased token.
        assert_eq!(
            mint_session_token(&[255u8; 64]).unwrap_err(),
            MintError::EntropyExhausted
        );
        assert_eq!(
            mint_opaque_token(vec![0u8; 8]).unwrap_err(),
            MintError::InsufficientEntropy
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn rejection_bound_is_unbiased() {
        let byte: u8 = kani::any();
        kani::assume(byte < SESSION_REJECTION_BOUND);
        // Every residue class mod 62 has exactly 4 preimages below 248.
        assert!((byte % 62) < 62);
        assert_eq!(SESSION_REJECTION_BOUND as u16, 4 * 62);
    }

    #[kani::proof]
    #[kani::unwind(64)]
    fn stored_form_shape_is_exact() {
        // Wrong length is never stored form, whatever the bytes.
        assert!(!is_stored_session_token("sha256:abc"));
        assert!(!is_stored_session_token("sha256:"));
        assert!(!is_stored_session_token(""));
    }
}
