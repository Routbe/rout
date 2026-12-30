//! Hybrid X25519 + ML-KEM-768 envelope for ledger entries
//! (feature `primitives`). Both shared secrets are required: the
//! AEAD key is HKDF-SHA-256 over `x25519_ss || mlkem_ss` with the
//! full transcript (recipient keys, ephemeral key, ML-KEM
//! ciphertext, canonical header) as salt/AAD, so breaking or
//! tampering with either leg alone yields an authentication
//! failure, not a downgrade. The test suite mutates each leg
//! separately and requires failure every time.
//!
//! Wire format:
//! `header(11) || ephemeral_x25519(32) || mlkem_ct(1088) ||
//!  nonce(24) || aead_ct(bucket + 16)`
//! The header is the canonical ledger header; `ciphertext_len`
//! counts everything after the header. No sender key, no recipient
//! identity: the recipient is addressed only by possession of the
//! private keys, and the key-id bound into the AAD is a truncated
//! hash of the recipient public keys, never transmitted.
//!
//! Randomness is caller-supplied: ephemeral X25519 secret (32 B),
//! ML-KEM encapsulation coins (32 B) and AEAD nonce (24 B) must be
//! fresh uniform bytes per entry. Reusing the ephemeral secret or
//! coins across entries links them and voids confidentiality.

use alloc::vec::Vec;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, KeyExport};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::ledger::{self, Header, HEADER_LEN};

pub const X25519_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const DOMAIN: &[u8] = b"ROUT-CORE-SUITE/envelope/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Ledger(ledger::Error),
    BadKey,
    BadLength,
    /// AEAD verification failed: wrong recipient, tampered header,
    /// tampered X25519 leg, tampered ML-KEM leg, or corrupted
    /// ciphertext. Deliberately one error for all of them — the
    /// opener must not become a distinguishing oracle.
    OpenFailed,
}

impl From<ledger::Error> for Error {
    fn from(e: ledger::Error) -> Self {
        Error::Ledger(e)
    }
}

/// Recipient public keys (what a sender needs).
#[derive(Clone)]
pub struct RecipientPublic {
    pub x25519: [u8; X25519_LEN],
    pub mlkem_ek: [u8; MLKEM_EK_LEN],
}

/// Recipient secret material, derived from caller-held seeds.
/// Zeroized on drop where the underlying types support it.
pub struct RecipientSecret {
    x25519: x25519_dalek::StaticSecret,
    mlkem_dk: ml_kem::ml_kem_768::DecapsulationKey,
}

impl RecipientSecret {
    /// Build from a 32-byte X25519 secret and a 64-byte ML-KEM seed
    /// (FIPS 203 seed form). Both must be uniform random and are
    /// the recipient's long-term custody material.
    pub fn from_seeds(x25519_secret: [u8; 32], mlkem_seed: [u8; 64]) -> Self {
        let dk = ml_kem::ml_kem_768::DecapsulationKey::from_seed(mlkem_seed.into());
        RecipientSecret {
            x25519: x25519_dalek::StaticSecret::from(x25519_secret),
            mlkem_dk: dk,
        }
    }

    pub fn public(&self) -> RecipientPublic {
        let ek = self.mlkem_dk.encapsulation_key().to_bytes();
        let mut mlkem_ek = [0u8; MLKEM_EK_LEN];
        mlkem_ek.copy_from_slice(&ek);
        RecipientPublic {
            x25519: x25519_dalek::PublicKey::from(&self.x25519).to_bytes(),
            mlkem_ek,
        }
    }
}

fn key_id(public: &RecipientPublic) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(public.x25519);
    h.update(public.mlkem_ek);
    let out = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&out[..16]);
    id
}

fn derive_key(
    x_ss: &[u8],
    ml_ss: &[u8],
    header: &[u8; HEADER_LEN],
    recipient: &RecipientPublic,
    ephemeral_pub: &[u8; 32],
    mlkem_ct: &[u8],
) -> [u8; 32] {
    // Transcript hash as HKDF salt binds the key to both recipient
    // keys and both ephemeral legs; IKM is the concatenation of the
    // two shared secrets (hybrid combiner: secure if either leg is).
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(header);
    h.update(key_id(recipient));
    h.update(ephemeral_pub);
    h.update(mlkem_ct);
    let salt = h.finalize();
    let mut ikm = Vec::with_capacity(x_ss.len() + ml_ss.len());
    ikm.extend_from_slice(x_ss);
    ikm.extend_from_slice(ml_ss);
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut key = [0u8; 32];
    hk.expand(DOMAIN, &mut key)
        .expect("32-byte HKDF output is always valid");
    ikm.zeroize();
    key
}

fn aad(
    header: &[u8; HEADER_LEN],
    recipient: &RecipientPublic,
    ephemeral_pub: &[u8; 32],
    mlkem_ct: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + 16 + 32 + mlkem_ct.len());
    out.extend_from_slice(header);
    out.extend_from_slice(&key_id(recipient));
    out.extend_from_slice(ephemeral_pub);
    out.extend_from_slice(mlkem_ct);
    out
}

/// Seal `plaintext` for `recipient` into a canonical ledger wire
/// entry for `epoch_day`. See module docs for the randomness
/// contract.
pub fn seal(
    recipient: &RecipientPublic,
    epoch_day: u32,
    plaintext: &[u8],
    ephemeral_secret: [u8; 32],
    mlkem_coins: [u8; 32],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, Error> {
    let (bucket, padded) = ledger::pad(plaintext)?;
    let ciphertext_len = (X25519_LEN + MLKEM_CT_LEN + NONCE_LEN + padded.len() + TAG_LEN) as u32;
    let header = Header {
        epoch_day,
        bucket,
        ciphertext_len,
    }
    .encode();

    let eph = x25519_dalek::StaticSecret::from(ephemeral_secret);
    let eph_pub = x25519_dalek::PublicKey::from(&eph).to_bytes();
    let recip_pub = x25519_dalek::PublicKey::from(recipient.x25519);
    let x_ss = eph.diffie_hellman(&recip_pub);
    // Reject contributory (small-order) recipient keys: an all-zero
    // shared secret would silently drop the X25519 leg.
    if x_ss.as_bytes().iter().all(|&b| b == 0) {
        return Err(Error::BadKey);
    }

    let ek = ml_kem::ml_kem_768::EncapsulationKey::new(&recipient.mlkem_ek.into())
        .map_err(|_| Error::BadKey)?;
    let (ml_ct, ml_ss) = ek.encapsulate_deterministic(&mlkem_coins.into());

    let mut key = derive_key(
        x_ss.as_bytes(),
        &ml_ss,
        &header,
        recipient,
        &eph_pub,
        &ml_ct,
    );
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &padded,
                aad: &aad(&header, recipient, &eph_pub, &ml_ct),
            },
        )
        .map_err(|_| Error::OpenFailed)?;

    let mut wire = Vec::with_capacity(HEADER_LEN + ciphertext_len as usize);
    wire.extend_from_slice(&header);
    wire.extend_from_slice(&eph_pub);
    wire.extend_from_slice(&ml_ct);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ct);
    Ok(wire)
}

/// Open a wire entry with the recipient secret. Every failure after
/// framing is the single [`Error::OpenFailed`].
pub fn open(secret: &RecipientSecret, wire: &[u8]) -> Result<Vec<u8>, Error> {
    let header = Header::decode(wire)?;
    if wire.len() != HEADER_LEN + header.ciphertext_len as usize {
        return Err(Error::BadLength);
    }
    let body = &wire[HEADER_LEN..];
    if body.len() < X25519_LEN + MLKEM_CT_LEN + NONCE_LEN + TAG_LEN {
        return Err(Error::BadLength);
    }
    let (eph_pub, rest) = body.split_at(X25519_LEN);
    let (ml_ct, rest) = rest.split_at(MLKEM_CT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    if ct.len() != header.bucket as usize + TAG_LEN {
        return Err(Error::BadLength);
    }
    let mut eph_pub_arr = [0u8; 32];
    eph_pub_arr.copy_from_slice(eph_pub);
    let x_ss = secret
        .x25519
        .diffie_hellman(&x25519_dalek::PublicKey::from(eph_pub_arr));
    if x_ss.as_bytes().iter().all(|&b| b == 0) {
        return Err(Error::OpenFailed);
    }
    let ml_ct_arr: ml_kem::ml_kem_768::Ciphertext =
        ml_ct.try_into().map_err(|_| Error::BadLength)?;
    let ml_ss = secret.mlkem_dk.decapsulate(&ml_ct_arr);

    let public = secret.public();
    let header_bytes: [u8; HEADER_LEN] = wire[..HEADER_LEN]
        .try_into()
        .map_err(|_| Error::BadLength)?;
    let mut key = derive_key(
        x_ss.as_bytes(),
        &ml_ss,
        &header_bytes,
        &public,
        &eph_pub_arr,
        ml_ct,
    );
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let padded = cipher
        .decrypt(
            nonce.try_into().map_err(|_| Error::BadLength)?,
            Payload {
                msg: ct,
                aad: &aad(&header_bytes, &public, &eph_pub_arr, ml_ct),
            },
        )
        .map_err(|_| Error::OpenFailed)?;
    ledger::unpad(&padded, header.bucket).map_err(|_| Error::OpenFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::DeliveryRing;

    fn recipient(seed: u8) -> RecipientSecret {
        RecipientSecret::from_seeds([seed; 32], [seed.wrapping_add(1); 64])
    }

    fn seal_sample(secret: &RecipientSecret, msg: &[u8], coins: u8) -> Vec<u8> {
        seal(
            &secret.public(),
            100,
            msg,
            [coins; 32],
            [coins.wrapping_add(7); 32],
            [coins.wrapping_add(13); NONCE_LEN],
        )
        .unwrap()
    }

    #[test]
    fn roundtrip_and_ring_insert() {
        let secret = recipient(3);
        let wire = seal_sample(&secret, b"delivery note", 9);
        assert_eq!(open(&secret, &wire).unwrap(), b"delivery note");
        let mut ring = DeliveryRing::new(100);
        ring.insert(wire).unwrap();
        assert_eq!(ring.len(), 1);
    }

    #[test]
    fn indistinguishability_same_bucket_same_length() {
        // Different plaintexts (length + content) in one PADME
        // bucket, different ephemeral material: identical wire
        // length, different wire bytes, no plaintext substring.
        let secret = recipient(4);
        let a = seal_sample(&secret, &[0x41; 101], 21);
        let b = seal_sample(&secret, &[0x42; 108], 22);
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b);
        assert!(!a.windows(8).any(|w| w == [0x41; 8]));
        // Header (the only plaintext metadata) is identical apart
        // from nothing at all: same day, same bucket, same length.
        assert_eq!(a[..HEADER_LEN], b[..HEADER_LEN]);
    }

    #[test]
    fn tampering_either_leg_or_header_fails() {
        let secret = recipient(5);
        let wire = seal_sample(&secret, b"hybrid or nothing", 31);
        // Byte offsets: header epoch, ephemeral X25519, ML-KEM ct,
        // nonce, AEAD ct.
        for pos in [
            4usize,
            HEADER_LEN,
            HEADER_LEN + 32,
            HEADER_LEN + 32 + MLKEM_CT_LEN,
            wire.len() - 1,
        ] {
            let mut m = wire.clone();
            m[pos] ^= 1;
            assert_eq!(
                open(&secret, &m),
                Err(Error::OpenFailed),
                "tamper at {pos} must fail"
            );
        }
        // Wrong recipient entirely.
        let other = recipient(6);
        assert_eq!(open(&other, &wire), Err(Error::OpenFailed));
        // Truncation / extension are framing errors.
        assert!(open(&secret, &wire[..wire.len() - 1]).is_err());
        let mut ext = wire.clone();
        ext.push(0);
        assert!(open(&secret, &ext).is_err());
    }

    #[test]
    fn small_order_recipient_key_rejected() {
        let mut public = recipient(7).public();
        public.x25519 = [0u8; 32];
        let r = seal(&public, 100, b"x", [1; 32], [2; 32], [3; NONCE_LEN]);
        assert_eq!(r, Err(Error::BadKey));
    }
}
