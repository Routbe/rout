//! KR2 suite s1 wire format — Sans-IO implementation of
//! `docs/security/KR2-S1-WIRE-FORMAT.md` (PR #345):
//! AES-256-GCM-SIV (RFC 8452) + CMT-4 committing tag
//! `T* = SHA-256("rout-kr2-s1-commit" || lp(K) || lp(nonce) ||
//! lp(AAD) || lp(base_ciphertext))`, HKDF-SHA256 key derivation,
//! free-form and context AAD, PADME/fixed plaintext framing.
//!
//! Production rule from the spec, unchanged here: sealing/opening
//! with real material happens only inside the Rust Key-Broker on
//! hardware AES; this crate is the shared conformance core the
//! broker and future native clients (ADR-000 rout-core) build on.
//! The deterministic seal takes an explicit nonce for golden
//! vectors and broker use — production callers never choose one.

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use alloc::{format, string::String, vec::Vec};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::encoding::{base64_decode_canonical, base64_encode, push_lp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Empty mandatory field, bad kid shape, oversize plaintext.
    InvalidInput,
    /// Wire value does not strict-parse (prefix/kid/suite/base64).
    MalformedWire,
    /// Commitment or AEAD verification failed. One opaque variant:
    /// callers must not learn which check failed.
    CryptoMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    Padme,
    Fixed,
}

impl Padding {
    pub fn as_str(self) -> &'static str {
        match self {
            Padding::Padme => "padme",
            Padding::Fixed => "fixed",
        }
    }
}

/// Context-path binding fields (all mandatory, non-empty).
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub purpose: &'a str,
    pub padding: Padding,
    pub schema_ver: u32,
    pub table: &'a str,
    pub column: &'a str,
    pub row_id: &'a str,
    pub subject_id: &'a str,
}

const MAX_PLAINTEXT: usize = 64 * 1024;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let inner_hash = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    Sha256::digest(&outer).into()
}

/// HKDF-SHA256 (RFC 5869), L=32: one expand block.
fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha256(salt, ikm);
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(1);
    Zeroizing::new(hmac_sha256(&prk, &msg))
}

fn derive_key(material: &str, purpose_label: &str, kid: &str) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::new();
    info.extend_from_slice(b"rout-kr2-s1-key");
    push_lp(&mut info, purpose_label.as_bytes());
    push_lp(&mut info, kid.as_bytes());
    hkdf_sha256_32(material.as_bytes(), b"rout-kr2-s1", &info)
}

pub fn free_form_aad(kid: &str, purpose_label: &str, caller_aad: &str) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"rout-kr2-s1-aad");
    push_lp(&mut aad, kid.as_bytes());
    push_lp(&mut aad, purpose_label.as_bytes());
    push_lp(&mut aad, caller_aad.as_bytes());
    aad
}

pub fn context_aad(kid: &str, ctx: &Context<'_>) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"rout-kr2-ctx-v2");
    push_lp(&mut aad, kid.as_bytes());
    push_lp(&mut aad, b"s1");
    push_lp(&mut aad, ctx.purpose.as_bytes());
    push_lp(&mut aad, ctx.padding.as_str().as_bytes());
    push_lp(&mut aad, format!("{}", ctx.schema_ver).as_bytes());
    push_lp(&mut aad, ctx.table.as_bytes());
    push_lp(&mut aad, ctx.column.as_bytes());
    push_lp(&mut aad, ctx.row_id.as_bytes());
    push_lp(&mut aad, ctx.subject_id.as_bytes());
    aad
}

/// PADME bucket for a framed length, 64-byte floor (spec).
pub fn padme_bucket(framed_len: usize) -> usize {
    if framed_len <= 64 {
        return 64;
    }
    let e = usize::BITS as usize - 1 - framed_len.leading_zeros() as usize;
    let s = (usize::BITS as usize - 1 - e.leading_zeros() as usize) + 1;
    let last = e - s;
    let mask = (1usize << last) - 1;
    (framed_len + mask) & !mask
}

const FIXED_BUCKETS: [usize; 5] = [256, 1024, 4096, 16384, 65536];

pub fn frame_plaintext(plaintext: &[u8], padding: Padding) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::InvalidInput);
    }
    let framed_len = 4 + plaintext.len();
    let bucket = match padding {
        Padding::Padme => padme_bucket(framed_len),
        Padding::Fixed => *FIXED_BUCKETS
            .iter()
            .find(|&&b| b >= framed_len)
            .ok_or(Error::InvalidInput)?,
    };
    let mut out = Vec::with_capacity(bucket);
    out.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out.extend_from_slice(plaintext);
    out.resize(bucket, 0);
    Ok(out)
}

/// Strict canonical unpadding: exact bucket, all-zero pad.
pub fn unframe_plaintext(framed: &[u8], padding: Padding) -> Result<Vec<u8>, Error> {
    if framed.len() < 4 {
        return Err(Error::CryptoMismatch);
    }
    let len = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
    if len > MAX_PLAINTEXT || 4 + len > framed.len() {
        return Err(Error::CryptoMismatch);
    }
    let expected = match padding {
        Padding::Padme => padme_bucket(4 + len),
        Padding::Fixed => match FIXED_BUCKETS.iter().find(|&&b| b >= 4 + len) {
            Some(&b) => b,
            None => return Err(Error::CryptoMismatch),
        },
    };
    if framed.len() != expected || framed[4 + len..].iter().any(|&b| b != 0) {
        return Err(Error::CryptoMismatch);
    }
    Ok(framed[4..4 + len].to_vec())
}

fn commitment(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], base_ct: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rout-kr2-s1-commit");
    let mut buf = Vec::new();
    push_lp(&mut buf, key);
    push_lp(&mut buf, nonce);
    push_lp(&mut buf, aad);
    push_lp(&mut buf, base_ct);
    h.update(&buf);
    h.finalize().into()
}

fn valid_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= 16
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Deterministic seal (conformance / broker-internal). Returns the
/// wire ciphertext and `iv` exactly as stored.
pub fn seal_deterministic(
    material: &str,
    kid: &str,
    purpose_label: &str,
    aad: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<(String, String), Error> {
    if material.is_empty() || purpose_label.is_empty() || !valid_kid(kid) {
        return Err(Error::InvalidInput);
    }
    let key = derive_key(material, purpose_label, kid);
    let cipher = Aes256GcmSiv::new_from_slice(&*key).map_err(|_| Error::InvalidInput)?;
    let base_ct = cipher
        .encrypt(
            &Nonce::try_from(nonce.as_slice()).map_err(|_| Error::InvalidInput)?,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::CryptoMismatch)?;
    let tag = commitment(&key, nonce, aad, &base_ct);
    let mut body = base_ct;
    body.extend_from_slice(&tag);
    Ok((
        format!("kr2.{kid}.s1.{}", base64_encode(&body)),
        base64_encode(nonce),
    ))
}

/// Open a wire value. Commitment is verified in constant time
/// before the base AEAD runs (spec order).
pub fn open(
    material: &str,
    kid: &str,
    purpose_label: &str,
    aad: &[u8],
    ciphertext: &str,
    iv: &str,
) -> Result<Vec<u8>, Error> {
    if material.is_empty() || purpose_label.is_empty() || !valid_kid(kid) {
        return Err(Error::InvalidInput);
    }
    let prefix = format!("kr2.{kid}.s1.");
    let body_b64 = ciphertext
        .strip_prefix(&prefix)
        .ok_or(Error::MalformedWire)?;
    let body = base64_decode_canonical(body_b64).ok_or(Error::MalformedWire)?;
    // Minimum body: 16-byte GCM-SIV tag (empty plaintext) + 32-byte T*.
    if body.len() < 48 {
        return Err(Error::MalformedWire);
    }
    let nonce_bytes = base64_decode_canonical(iv).ok_or(Error::MalformedWire)?;
    let nonce: [u8; 12] = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::MalformedWire)?;
    let (base_ct, tag) = body.split_at(body.len() - 32);
    let key = derive_key(material, purpose_label, kid);
    let expected = commitment(&key, &nonce, aad, base_ct);
    if expected.ct_eq(tag).unwrap_u8() != 1 {
        return Err(Error::CryptoMismatch);
    }
    let cipher = Aes256GcmSiv::new_from_slice(&*key).map_err(|_| Error::InvalidInput)?;
    cipher
        .decrypt(
            &Nonce::try_from(nonce.as_slice()).map_err(|_| Error::MalformedWire)?,
            Payload { msg: base_ct, aad },
        )
        .map_err(|_| Error::CryptoMismatch)
}

fn check_context(ctx: &Context<'_>) -> Result<(), Error> {
    if ctx.purpose.is_empty()
        || ctx.schema_ver == 0
        || ctx.table.is_empty()
        || ctx.column.is_empty()
        || ctx.row_id.is_empty()
        || ctx.subject_id.is_empty()
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub fn seal_context_deterministic(
    material: &str,
    kid: &str,
    ctx: &Context<'_>,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<(String, String), Error> {
    check_context(ctx)?;
    let framed = frame_plaintext(plaintext, ctx.padding)?;
    seal_deterministic(
        material,
        kid,
        ctx.purpose,
        &context_aad(kid, ctx),
        nonce,
        &framed,
    )
}

pub fn open_context(
    material: &str,
    kid: &str,
    ctx: &Context<'_>,
    ciphertext: &str,
    iv: &str,
) -> Result<Vec<u8>, Error> {
    check_context(ctx)?;
    let framed = open(
        material,
        kid,
        ctx.purpose,
        &context_aad(kid, ctx),
        ciphertext,
        iv,
    )?;
    unframe_plaintext(&framed, ctx.padding)
}
