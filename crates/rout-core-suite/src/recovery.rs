//! Passphrase-wrapped recovery secret (feature `primitives`):
//! Argon2id derives a key-encryption key from the passphrase, the
//! recovery secret is sealed under XChaCha20-Poly1305, and the
//! sealed blob is what Shamir shares split. A share holder alone
//! learns nothing without k shares; k shares alone learn nothing
//! without the passphrase; the passphrase alone learns nothing
//! without k shares. Each factor is independently necessary.
//!
//! Parameters are explicit and stored in the blob header so they
//! can be raised later without ambiguity. The production floor is
//! RFC 9106's first recommended Argon2id profile (m = 64 MiB,
//! t = 3, p = 4); [`wrap`] refuses parameters below the OWASP
//! minimum (m = 19 MiB, t = 2, p = 1) so a caller cannot silently
//! weaken custody. Tests use the floor, never below it.

use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use zeroize::Zeroize;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
/// version(1) || m_kib(4 BE) || t(4 BE) || p(4 BE) || salt(16) ||
/// nonce(24)
pub const HEADER_LEN: usize = 1 + 12 + SALT_LEN + NONCE_LEN;
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"ROUT-CORE-SUITE/recovery-wrap/v1";

/// RFC 9106 first recommended Argon2id profile.
pub const PRODUCTION_PARAMS: KdfParams = KdfParams {
    m_kib: 65_536,
    t: 3,
    p: 4,
};
/// OWASP minimum; anything below is refused.
pub const MIN_PARAMS: KdfParams = KdfParams {
    m_kib: 19_456,
    t: 2,
    p: 1,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Parameters below the OWASP floor or invalid for Argon2id.
    WeakParams,
    BadLength,
    BadVersion,
    /// Wrong passphrase or corrupted blob. One error for both.
    UnwrapFailed,
}

fn derive(passphrase: &[u8], salt: &[u8], params: KdfParams) -> Result<[u8; 32], Error> {
    if params.m_kib < MIN_PARAMS.m_kib || params.t < MIN_PARAMS.t || params.p < 1 {
        return Err(Error::WeakParams);
    }
    let argon_params =
        Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|_| Error::WeakParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|_| Error::WeakParams)?;
    Ok(key)
}

/// Wrap `secret` under `passphrase`. `salt` and `nonce` must be
/// fresh uniform random bytes per wrap.
pub fn wrap(
    passphrase: &[u8],
    secret: &[u8],
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, Error> {
    let mut key = derive(passphrase, &salt, params)?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(VERSION);
    header.extend_from_slice(&params.m_kib.to_be_bytes());
    header.extend_from_slice(&params.t.to_be_bytes());
    header.extend_from_slice(&params.p.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let mut aad = Vec::with_capacity(DOMAIN.len() + header.len());
    aad.extend_from_slice(DOMAIN);
    aad.extend_from_slice(&header);
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: secret,
                aad: &aad,
            },
        )
        .map_err(|_| Error::UnwrapFailed)?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Unwrap a blob produced by [`wrap`]. Parameters are read from the
/// header and still floor-checked, so a downgraded header is
/// refused before any KDF work happens.
pub fn unwrap(passphrase: &[u8], blob: &[u8]) -> Result<Vec<u8>, Error> {
    if blob.len() < HEADER_LEN + 16 {
        return Err(Error::BadLength);
    }
    if blob[0] != VERSION {
        return Err(Error::BadVersion);
    }
    let params = KdfParams {
        m_kib: u32::from_be_bytes([blob[1], blob[2], blob[3], blob[4]]),
        t: u32::from_be_bytes([blob[5], blob[6], blob[7], blob[8]]),
        p: u32::from_be_bytes([blob[9], blob[10], blob[11], blob[12]]),
    };
    let salt = &blob[13..13 + SALT_LEN];
    let nonce = &blob[13 + SALT_LEN..HEADER_LEN];
    let mut key = derive(passphrase, salt, params)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let mut aad = Vec::with_capacity(DOMAIN.len() + HEADER_LEN);
    aad.extend_from_slice(DOMAIN);
    aad.extend_from_slice(&blob[..HEADER_LEN]);
    cipher
        .decrypt(
            nonce.try_into().map_err(|_| Error::BadLength)?,
            Payload {
                msg: &blob[HEADER_LEN..],
                aad: &aad,
            },
        )
        .map_err(|_| Error::UnwrapFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::{combine, split};

    #[test]
    fn wrap_unwrap_and_wrong_passphrase() {
        let blob = wrap(
            b"correct horse battery staple",
            &[0x77; 32],
            MIN_PARAMS,
            [1; SALT_LEN],
            [2; NONCE_LEN],
        )
        .unwrap();
        assert_eq!(
            unwrap(b"correct horse battery staple", &blob).unwrap(),
            alloc::vec![0x77; 32]
        );
        assert_eq!(unwrap(b"wrong", &blob), Err(Error::UnwrapFailed));
        // Deterministic for fixed salt/nonce (Sans-IO): same inputs,
        // same blob. Fresh salt in production makes blobs unlinkable.
        let blob2 = wrap(
            b"correct horse battery staple",
            &[0x77; 32],
            MIN_PARAMS,
            [1; SALT_LEN],
            [2; NONCE_LEN],
        )
        .unwrap();
        assert_eq!(blob, blob2);
    }

    #[test]
    fn weak_params_refused_both_directions() {
        let weak = KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        assert_eq!(
            wrap(b"pw", &[1; 32], weak, [1; SALT_LEN], [2; NONCE_LEN]),
            Err(Error::WeakParams)
        );
        // Downgraded header on an otherwise valid blob.
        let mut blob = wrap(b"pw", &[1; 32], MIN_PARAMS, [1; SALT_LEN], [2; NONCE_LEN]).unwrap();
        blob[1..5].copy_from_slice(&8u32.to_be_bytes());
        assert_eq!(unwrap(b"pw", &blob), Err(Error::WeakParams));
    }

    #[test]
    fn full_recovery_flow_shamir_plus_argon2id() {
        // Secret -> Argon2id wrap -> Shamir 3-of-5 -> any 3 shares
        // -> unwrap. k-1 shares cannot even form the blob; k shares
        // without the passphrase cannot open it.
        let secret = [0x99u8; 32];
        let blob = wrap(
            b"passphrase",
            &secret,
            MIN_PARAMS,
            [3; SALT_LEN],
            [4; NONCE_LEN],
        )
        .unwrap();
        let rand: Vec<u8> = (0..2 * blob.len()).map(|i| (i * 31) as u8).collect();
        let shares = split(&blob, 3, 5, &rand).unwrap();
        assert!(combine(&shares[..2], 3).is_err());
        let recovered_blob = combine(&shares[1..4], 3).unwrap();
        assert_eq!(recovered_blob, blob);
        assert_eq!(unwrap(b"passphrase", &recovered_blob).unwrap(), secret);
        assert_eq!(unwrap(b"nope", &recovered_blob), Err(Error::UnwrapFailed));
    }
}
