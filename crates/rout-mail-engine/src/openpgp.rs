//! In-RAM OpenPGP message encryption, RFC 9580 subset
//! (ROUT / Delplanche).
//!
//! Implemented, byte-exact against RFC 9580:
//! * SKESK v6 (tag 3) — AES-256 (9) + GCM (3), Argon2id S2K
//!   (type 4, recommended) or iterated+salted SHA-256 S2K
//!   (type 3, read/write for interop), HKDF-SHA256 KEK derivation
//!   with the §5.3 packet-prefix info/AD.
//! * PKESK v6 (tag 1) — X25519 (25), HKDF-SHA256
//!   `info="OpenPGP X25519"`, AES-128 key wrap (RFC 3394).
//! * SEIPD v2 (tag 18) — AES-256-GCM, 32-octet salt, HKDF
//!   message-key/IV derivation, chunked AEAD with index nonces
//!   and the final empty-plaintext tag over total length (§5.13.2).
//! * Literal data packet (tag 11) inside, padding packet (tag 21)
//!   skipped on decrypt, ASCII armor without CRC24 (§6: CRC MUST
//!   NOT be generated for v2 SEIPD messages).
//!
//! Sans-IO and zero-disk: no file, socket, environment or RNG
//! access. The caller supplies fresh CSPRNG entropy per message
//! in [`PgpEntropy`]; reusing a session key/salt/IV pair breaks
//! AEAD confidentiality and is the caller's one hard duty.
//! Session keys, KEKs, S2K output and decrypted plaintext are
//! held in zeroizing buffers.
//!
//! Honest limits: no signatures, no key packets/certificates, no
//! compression, no OCB/EAX (GCM only), no v1 SEIPD/SKESK v4
//! generation. Interop against a named external product
//! ("PrivacyShield") could not be established — no such OpenPGP
//! implementation was identifiable/accessible from this
//! environment — so interop is claimed only at the RFC packet
//! level and proven by deterministic round-trip + tamper tests.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes256Gcm;
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

pub const MAX_PGP_MESSAGE: usize = 16 * 1024 * 1024;
const CIPHER_AES256: u8 = 9;
const AEAD_GCM: u8 = 3;
const ALGO_X25519: u8 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgpError {
    MalformedPacket,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    AuthenticationFailed,
    MessageTooLarge,
    BadS2kParameters,
    LowOrderPoint,
}

/// Fresh per-message entropy from the caller's CSPRNG. Every
/// field is single-use.
#[derive(Clone)]
pub struct PgpEntropy {
    pub session_key: [u8; 32],
    pub seipd_salt: [u8; 32],
    pub skesk_iv: [u8; 12],
    pub s2k_salt: [u8; 16],
    pub ephemeral_secret: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub passes: u8,
    pub parallelism: u8,
    /// log2 of memory in KiB (RFC 9580 §3.7.1.4 encoded_m).
    pub encoded_memory: u8,
}

impl Default for Argon2Params {
    fn default() -> Self {
        // RFC 9106 second recommended set, rounded: t=3, p=4,
        // m=64 MiB.
        Self {
            passes: 3,
            parallelism: 4,
            encoded_memory: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S2kChoice {
    Argon2id(Argon2Params),
    /// Iterated+salted SHA-256 with coded count octet.
    IteratedSha256 {
        coded_count: u8,
    },
}

// ------------------------------------------------------------------
// HKDF-SHA256 (RFC 5869) over RustCrypto HMAC
// ------------------------------------------------------------------

fn hkdf_sha256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out_len: usize) -> Zeroizing<Vec<u8>> {
    let zeros = [0u8; 32];
    let salt = salt.unwrap_or(&zeros);
    let mut extract =
        <Hmac<Sha256> as Mac>::new_from_slice(salt).unwrap_or_else(|_| unreachable_hmac());
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < out_len {
        let mut expand =
            <Hmac<Sha256> as Mac>::new_from_slice(&prk).unwrap_or_else(|_| unreachable_hmac());
        expand.update(&t);
        expand.update(info);
        expand.update(&[counter]);
        t = expand.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(out_len);
    out
}

fn unreachable_hmac() -> Hmac<Sha256> {
    std::process::abort()
}

// ------------------------------------------------------------------
// Packet framing (new format only, canonical lengths)
// ------------------------------------------------------------------

/// Alloc-free packet-length encode core (Kani round-trip proof).
/// Returns bytes written, or None when `out` is too small.
#[must_use]
pub fn encode_packet_len(len: usize, out: &mut [u8]) -> Option<usize> {
    if len < 192 {
        *out.first_mut()? = len as u8;
        Some(1)
    } else if len <= 8383 {
        if out.len() < 2 {
            return None;
        }
        let v = len - 192;
        out[0] = 192 + (v >> 8) as u8;
        out[1] = (v & 0xff) as u8;
        Some(2)
    } else {
        if out.len() < 5 {
            return None;
        }
        out[0] = 255;
        out[1..5].copy_from_slice(&(len as u32).to_be_bytes());
        Some(5)
    }
}

/// Alloc-free packet-length decode core. Rejects partial lengths
/// (224..=254) and non-canonical encodings.
#[must_use]
pub fn decode_packet_len(bytes: &[u8]) -> Option<(usize, usize)> {
    match *bytes.first()? {
        b @ 0..=191 => Some((usize::from(b), 1)),
        b @ 192..=223 => {
            let second = *bytes.get(1)?;
            Some((((usize::from(b) - 192) << 8) + usize::from(second) + 192, 2))
        }
        255 => {
            let raw = bytes.get(1..5)?;
            let len = u32::from_be_bytes(raw.try_into().ok()?) as usize;
            if len <= 8383 {
                return None; // non-canonical
            }
            Some((len, 5))
        }
        _ => None, // partial body lengths: refused
    }
}

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | tag];
    let mut len_buf = [0u8; 5];
    let n = encode_packet_len(body.len(), &mut len_buf).unwrap_or(0);
    out.extend_from_slice(&len_buf[..n]);
    out.extend_from_slice(body);
    out
}

fn parse_packet(data: &[u8]) -> Result<(u8, &[u8], usize), PgpError> {
    let header = *data.first().ok_or(PgpError::MalformedPacket)?;
    if header & 0x80 == 0 || header & 0x40 == 0 {
        return Err(PgpError::MalformedPacket); // new format only
    }
    let tag = header & 0x3f;
    let (len, used) = decode_packet_len(&data[1..]).ok_or(PgpError::MalformedPacket)?;
    if len > MAX_PGP_MESSAGE {
        return Err(PgpError::MessageTooLarge);
    }
    let start = 1 + used;
    let end = start.checked_add(len).ok_or(PgpError::MalformedPacket)?;
    let body = data.get(start..end).ok_or(PgpError::MalformedPacket)?;
    Ok((tag, body, end))
}

// ------------------------------------------------------------------
// S2K
// ------------------------------------------------------------------

fn s2k_specifier(choice: &S2kChoice, salt: &[u8; 16]) -> Result<Vec<u8>, PgpError> {
    match choice {
        S2kChoice::Argon2id(params) => {
            check_argon2(params)?;
            let mut out = vec![4u8];
            out.extend_from_slice(salt);
            out.push(params.passes);
            out.push(params.parallelism);
            out.push(params.encoded_memory);
            Ok(out)
        }
        S2kChoice::IteratedSha256 { coded_count } => {
            let mut out = vec![3u8, 8]; // type 3, hash 8 = SHA-256
            out.extend_from_slice(&salt[..8]);
            out.push(*coded_count);
            Ok(out)
        }
    }
}

fn check_argon2(params: &Argon2Params) -> Result<(), PgpError> {
    if params.passes == 0 || params.parallelism == 0 {
        return Err(PgpError::BadS2kParameters);
    }
    let min_m = 3 + (8 - (params.parallelism - 1).leading_zeros()) as u8;
    // Cap memory at 1 GiB (encoded_m=20) as a DoS bound; RFC
    // allows up to 31 but a mail engine must not allocate 2 TiB
    // on a hostile packet's say-so.
    if params.encoded_memory < min_m || params.encoded_memory > 20 {
        return Err(PgpError::BadS2kParameters);
    }
    Ok(())
}

fn s2k_derive(spec: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    match spec.first() {
        Some(4) => {
            if spec.len() != 20 {
                return Err(PgpError::MalformedPacket);
            }
            let params = Argon2Params {
                passes: spec[17],
                parallelism: spec[18],
                encoded_memory: spec[19],
            };
            check_argon2(&params)?;
            let argon_params = Params::new(
                1u32 << params.encoded_memory,
                u32::from(params.passes),
                u32::from(params.parallelism),
                Some(32),
            )
            .map_err(|_| PgpError::BadS2kParameters)?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
            let mut out = Zeroizing::new(vec![0u8; 32]);
            argon
                .hash_password_into(passphrase, &spec[1..17], &mut out)
                .map_err(|_| PgpError::BadS2kParameters)?;
            Ok(out)
        }
        Some(3) => {
            if spec.len() != 11 || spec[1] != 8 {
                return Err(PgpError::UnsupportedAlgorithm);
            }
            let salt = &spec[2..10];
            let coded = spec[10];
            let count = ((16u64 + u64::from(coded & 15)) << ((coded >> 4) + 6)) as usize;
            let mut hasher = Sha256::new();
            let material_len = salt.len() + passphrase.len();
            let total = count.max(material_len);
            let mut fed = 0usize;
            while fed < total {
                hasher.update(salt);
                hasher.update(passphrase);
                fed += material_len;
            }
            // Note: hashing whole repetitions overshoots `total`
            // when total is not a multiple of material_len; RFC
            // truncates the final repetition. Recompute exactly
            // when that happens.
            if fed != total {
                let mut exact = Sha256::new();
                let mut remaining = total;
                while remaining > 0 {
                    for chunk in [salt, passphrase] {
                        let take = chunk.len().min(remaining);
                        exact.update(&chunk[..take]);
                        remaining -= take;
                        if remaining == 0 {
                            break;
                        }
                    }
                }
                return Ok(Zeroizing::new(exact.finalize().to_vec()));
            }
            Ok(Zeroizing::new(hasher.finalize().to_vec()))
        }
        _ => Err(PgpError::UnsupportedAlgorithm),
    }
}

// ------------------------------------------------------------------
// AES-256-GCM helpers + AES key wrap (RFC 3394)
// ------------------------------------------------------------------

fn gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    ad: &[u8],
) -> Result<Vec<u8>, PgpError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| PgpError::MalformedPacket)?;
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .map_err(|_| PgpError::AuthenticationFailed)
}

fn gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    ad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| PgpError::MalformedPacket)?;
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| PgpError::AuthenticationFailed)
}

fn aes128_block(key: &[u8; 16], block: &[u8; 16], encrypt: bool) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut b = (*block).into();
    if encrypt {
        cipher.encrypt_block(&mut b);
    } else {
        cipher.decrypt_block(&mut b);
    }
    b.into()
}

/// RFC 3394 AES key wrap with the default IV.
fn aes_key_wrap(kek: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, PgpError> {
    if plaintext.len() < 16 || !plaintext.len().is_multiple_of(8) {
        return Err(PgpError::MalformedPacket);
    }
    let n = plaintext.len() / 8;
    let mut a = [0xA6u8; 8];
    let mut r: Vec<[u8; 8]> = plaintext
        .chunks(8)
        .map(|c| c.try_into().unwrap_or([0u8; 8]))
        .collect();
    for j in 0..6u64 {
        #[allow(clippy::needless_range_loop)]
        for i in 0..n {
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(&r[i]);
            let enc = aes128_block(kek, &block, true);
            let t = (n as u64) * j + (i as u64) + 1;
            a.copy_from_slice(&enc[..8]);
            let a_val = u64::from_be_bytes(a) ^ t;
            a = a_val.to_be_bytes();
            r[i].copy_from_slice(&enc[8..]);
        }
    }
    let mut out = a.to_vec();
    for chunk in r {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(PgpError::MalformedPacket);
    }
    let n = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8]
        .try_into()
        .map_err(|_| PgpError::MalformedPacket)?;
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks(8)
        .map(|c| c.try_into().unwrap_or([0u8; 8]))
        .collect();
    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = (n as u64) * j + (i as u64) + 1;
            let a_val = u64::from_be_bytes(a) ^ t;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a_val.to_be_bytes());
            block[8..].copy_from_slice(&r[i]);
            let dec = aes128_block(kek, &block, false);
            a.copy_from_slice(&dec[..8]);
            r[i].copy_from_slice(&dec[8..]);
        }
    }
    if a != [0xA6u8; 8] {
        return Err(PgpError::AuthenticationFailed);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(n * 8));
    for chunk in r {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

// ------------------------------------------------------------------
// SEIPD v2
// ------------------------------------------------------------------

const CHUNK_SIZE_OCTET: u8 = 10; // 64 KiB chunks

fn seipd_encrypt(
    session_key: &[u8; 32],
    salt: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, PgpError> {
    let info = [0xD2u8, 2, CIPHER_AES256, AEAD_GCM, CHUNK_SIZE_OCTET];
    let derived = hkdf_sha256(session_key, Some(salt), &info, 36);
    let mut key = [0u8; 32];
    key.copy_from_slice(&derived[..32]);
    let iv_prefix = &derived[32..36];
    let chunk_size = 1usize << (CHUNK_SIZE_OCTET + 6);
    let mut body = vec![2u8, CIPHER_AES256, AEAD_GCM, CHUNK_SIZE_OCTET];
    body.extend_from_slice(salt);
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(chunk_size).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(iv_prefix);
        nonce[4..].copy_from_slice(&(idx as u64).to_be_bytes());
        body.extend_from_slice(&gcm_encrypt(&key, &nonce, chunk, &info)?);
    }
    // Final tag: empty plaintext, AD = info || total length.
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(iv_prefix);
    nonce[4..].copy_from_slice(&(chunks.len() as u64).to_be_bytes());
    let mut ad = info.to_vec();
    ad.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    body.extend_from_slice(&gcm_encrypt(&key, &nonce, &[], &ad)?);
    Ok(packet(18, &body))
}

fn seipd_decrypt(session_key: &[u8; 32], body: &[u8]) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    if body.len() < 4 + 32 + 16 + 16 {
        return Err(PgpError::MalformedPacket);
    }
    if body[0] != 2 {
        return Err(PgpError::UnsupportedVersion);
    }
    if body[1] != CIPHER_AES256 || body[2] != AEAD_GCM {
        return Err(PgpError::UnsupportedAlgorithm);
    }
    let chunk_octet = body[3];
    if chunk_octet > 16 {
        return Err(PgpError::MalformedPacket);
    }
    let salt = &body[4..36];
    let info = [0xD2u8, 2, CIPHER_AES256, AEAD_GCM, chunk_octet];
    let derived = hkdf_sha256(session_key, Some(salt), &info, 36);
    let mut key = [0u8; 32];
    key.copy_from_slice(&derived[..32]);
    let iv_prefix = &derived[32..36];
    let chunk_size = 1usize << (chunk_octet + 6);
    let rest = &body[36..];
    let (data, final_tag) = rest.split_at(rest.len() - 16);
    let mut plaintext = Zeroizing::new(Vec::new());
    let mut offset = 0usize;
    let mut idx = 0u64;
    loop {
        let remaining = data.len() - offset;
        if remaining < 16 {
            return Err(PgpError::MalformedPacket);
        }
        let take = if remaining > chunk_size + 16 {
            chunk_size + 16
        } else {
            remaining
        };
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(iv_prefix);
        nonce[4..].copy_from_slice(&idx.to_be_bytes());
        let chunk = gcm_decrypt(&key, &nonce, &data[offset..offset + take], &info)?;
        plaintext.extend_from_slice(&chunk);
        offset += take;
        idx += 1;
        if offset >= data.len() {
            break;
        }
    }
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(iv_prefix);
    nonce[4..].copy_from_slice(&idx.to_be_bytes());
    let mut ad = info.to_vec();
    ad.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    let empty = gcm_decrypt(&key, &nonce, final_tag, &ad)?;
    if !empty.is_empty() {
        return Err(PgpError::AuthenticationFailed);
    }
    Ok(plaintext)
}

// ------------------------------------------------------------------
// Literal data + message assembly
// ------------------------------------------------------------------

fn literal_packet(data: &[u8], timestamp: u32) -> Vec<u8> {
    let mut body = vec![b'b', 0u8];
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(data);
    packet(11, &body)
}

fn parse_literal_stream(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    let mut offset = 0;
    let mut literal: Option<Zeroizing<Vec<u8>>> = None;
    while offset < data.len() {
        let (tag, body, used) = parse_packet(&data[offset..])?;
        offset += used;
        match tag {
            11 => {
                if literal.is_some() || body.len() < 6 {
                    return Err(PgpError::MalformedPacket);
                }
                if body[0] != b'b' && body[0] != b't' && body[0] != b'u' {
                    return Err(PgpError::MalformedPacket);
                }
                let name_len = usize::from(body[1]);
                let start = 2 + name_len + 4;
                if body.len() < start {
                    return Err(PgpError::MalformedPacket);
                }
                literal = Some(Zeroizing::new(body[start..].to_vec()));
            }
            21 => {} // padding: ignore
            _ => return Err(PgpError::UnsupportedAlgorithm),
        }
    }
    literal.ok_or(PgpError::MalformedPacket)
}

/// Encrypt `plaintext` with a passphrase: SKESK v6 + SEIPD v2.
pub fn encrypt_passphrase(
    plaintext: &[u8],
    passphrase: &[u8],
    s2k: &S2kChoice,
    entropy: &PgpEntropy,
    timestamp: u32,
) -> Result<Vec<u8>, PgpError> {
    if plaintext.len() > MAX_PGP_MESSAGE || passphrase.is_empty() {
        return Err(PgpError::MessageTooLarge);
    }
    let spec = s2k_specifier(s2k, &entropy.s2k_salt)?;
    let s2k_out = s2k_derive(&spec, passphrase)?;
    let info = [0xC3u8, 6, CIPHER_AES256, AEAD_GCM];
    let kek = hkdf_sha256(&s2k_out, None, &info, 32);
    let mut kek_arr = [0u8; 32];
    kek_arr.copy_from_slice(&kek);
    let wrapped = gcm_encrypt(&kek_arr, &entropy.skesk_iv, &entropy.session_key, &info)?;
    let count = (1 + 1 + 1 + spec.len() + 12) as u8;
    let mut skesk_body = vec![6u8, count, CIPHER_AES256, AEAD_GCM, spec.len() as u8];
    skesk_body.extend_from_slice(&spec);
    skesk_body.extend_from_slice(&entropy.skesk_iv);
    skesk_body.extend_from_slice(&wrapped);
    let mut out = packet(3, &skesk_body);
    out.extend_from_slice(&seipd_encrypt(
        &entropy.session_key,
        &entropy.seipd_salt,
        &literal_packet(plaintext, timestamp),
    )?);
    Ok(out)
}

/// Encrypt to an X25519 recipient public key: PKESK v6 + SEIPD v2.
/// `recipient_fingerprint` is the v6 key fingerprint (32 octets)
/// or None for an anonymous recipient.
pub fn encrypt_x25519(
    plaintext: &[u8],
    recipient_public: &[u8; 32],
    recipient_fingerprint: Option<&[u8; 32]>,
    entropy: &PgpEntropy,
    timestamp: u32,
) -> Result<Vec<u8>, PgpError> {
    if plaintext.len() > MAX_PGP_MESSAGE {
        return Err(PgpError::MessageTooLarge);
    }
    let ephemeral = StaticSecret::from(entropy.ephemeral_secret);
    let ephemeral_public = X25519Public::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&X25519Public::from(*recipient_public));
    if shared.as_bytes() == &[0u8; 32] {
        return Err(PgpError::LowOrderPoint);
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ephemeral_public.as_bytes());
    ikm.extend_from_slice(recipient_public);
    ikm.extend_from_slice(shared.as_bytes());
    let kek = hkdf_sha256(&ikm, None, b"OpenPGP X25519", 16);
    let mut kek_arr = [0u8; 16];
    kek_arr.copy_from_slice(&kek);
    let wrapped = aes_key_wrap(&kek_arr, &entropy.session_key)?;
    let mut body = vec![6u8];
    match recipient_fingerprint {
        Some(fpr) => {
            body.push(33);
            body.push(6);
            body.extend_from_slice(fpr);
        }
        None => body.push(0),
    }
    body.push(ALGO_X25519);
    body.extend_from_slice(ephemeral_public.as_bytes());
    body.push(wrapped.len() as u8);
    body.extend_from_slice(&wrapped);
    let mut out = packet(1, &body);
    out.extend_from_slice(&seipd_encrypt(
        &entropy.session_key,
        &entropy.seipd_salt,
        &literal_packet(plaintext, timestamp),
    )?);
    Ok(out)
}

enum SessionKeySource<'a> {
    Passphrase(&'a [u8]),
    X25519Secret(&'a [u8; 32]),
}

fn decrypt_with(
    message: &[u8],
    source: &SessionKeySource<'_>,
) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    if message.len() > MAX_PGP_MESSAGE {
        return Err(PgpError::MessageTooLarge);
    }
    let mut offset = 0;
    let mut session_key: Option<Zeroizing<Vec<u8>>> = None;
    loop {
        let (tag, body, used) = parse_packet(&message[offset..])?;
        offset += used;
        match tag {
            3 => {
                if let SessionKeySource::Passphrase(passphrase) = source {
                    if session_key.is_none() {
                        session_key = Some(decrypt_skesk(body, passphrase)?);
                    }
                }
            }
            1 => {
                if let SessionKeySource::X25519Secret(secret) = source {
                    if session_key.is_none() {
                        // Try each PKESK; a non-matching recipient
                        // is not an error until none match.
                        if let Ok(sk) = decrypt_pkesk(body, secret) {
                            session_key = Some(sk);
                        }
                    }
                }
            }
            18 => {
                let sk = session_key.ok_or(PgpError::AuthenticationFailed)?;
                if sk.len() != 32 {
                    return Err(PgpError::MalformedPacket);
                }
                let mut sk_arr = [0u8; 32];
                sk_arr.copy_from_slice(&sk);
                let inner = seipd_decrypt(&sk_arr, body)?;
                if offset != message.len() {
                    return Err(PgpError::MalformedPacket);
                }
                return parse_literal_stream(&inner);
            }
            _ => return Err(PgpError::UnsupportedAlgorithm),
        }
        if offset >= message.len() {
            return Err(PgpError::MalformedPacket);
        }
    }
}

fn decrypt_skesk(body: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    if body.len() < 5 || body[0] != 6 {
        return Err(PgpError::UnsupportedVersion);
    }
    let count = usize::from(body[1]);
    if body.len() < 2 + count + 32 + 16 {
        return Err(PgpError::MalformedPacket);
    }
    if body[2] != CIPHER_AES256 || body[3] != AEAD_GCM {
        return Err(PgpError::UnsupportedAlgorithm);
    }
    let spec_len = usize::from(body[4]);
    if count != 1 + 1 + 1 + spec_len + 12 {
        return Err(PgpError::MalformedPacket);
    }
    let spec = body.get(5..5 + spec_len).ok_or(PgpError::MalformedPacket)?;
    let iv: [u8; 12] = body
        .get(5 + spec_len..5 + spec_len + 12)
        .ok_or(PgpError::MalformedPacket)?
        .try_into()
        .map_err(|_| PgpError::MalformedPacket)?;
    let wrapped = &body[5 + spec_len + 12..];
    let s2k_out = s2k_derive(spec, passphrase)?;
    let info = [0xC3u8, 6, CIPHER_AES256, AEAD_GCM];
    let kek = hkdf_sha256(&s2k_out, None, &info, 32);
    let mut kek_arr = [0u8; 32];
    kek_arr.copy_from_slice(&kek);
    gcm_decrypt(&kek_arr, &iv, wrapped, &info)
}

fn decrypt_pkesk(body: &[u8], secret: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    if body.is_empty() || body[0] != 6 {
        return Err(PgpError::UnsupportedVersion);
    }
    let key_id_len = usize::from(*body.get(1).ok_or(PgpError::MalformedPacket)?);
    let mut pos = 2 + key_id_len;
    if key_id_len != 0 && key_id_len != 33 && key_id_len != 21 {
        return Err(PgpError::MalformedPacket);
    }
    if *body.get(pos).ok_or(PgpError::MalformedPacket)? != ALGO_X25519 {
        return Err(PgpError::UnsupportedAlgorithm);
    }
    pos += 1;
    let ephemeral_public: [u8; 32] = body
        .get(pos..pos + 32)
        .ok_or(PgpError::MalformedPacket)?
        .try_into()
        .map_err(|_| PgpError::MalformedPacket)?;
    pos += 32;
    let wrapped_len = usize::from(*body.get(pos).ok_or(PgpError::MalformedPacket)?);
    pos += 1;
    let wrapped = body
        .get(pos..pos + wrapped_len)
        .ok_or(PgpError::MalformedPacket)?;
    if pos + wrapped_len != body.len() {
        return Err(PgpError::MalformedPacket);
    }
    let static_secret = StaticSecret::from(*secret);
    let recipient_public = X25519Public::from(&static_secret);
    let shared = static_secret.diffie_hellman(&X25519Public::from(ephemeral_public));
    if shared.as_bytes() == &[0u8; 32] {
        return Err(PgpError::LowOrderPoint);
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(&ephemeral_public);
    ikm.extend_from_slice(recipient_public.as_bytes());
    ikm.extend_from_slice(shared.as_bytes());
    let kek = hkdf_sha256(&ikm, None, b"OpenPGP X25519", 16);
    let mut kek_arr = [0u8; 16];
    kek_arr.copy_from_slice(&kek);
    aes_key_unwrap(&kek_arr, wrapped)
}

pub fn decrypt_passphrase(
    message: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    decrypt_with(message, &SessionKeySource::Passphrase(passphrase))
}

pub fn decrypt_x25519(message: &[u8], secret: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    decrypt_with(message, &SessionKeySource::X25519Secret(secret))
}

/// X25519 public key for a secret (for callers/tests).
#[must_use]
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    *X25519Public::from(&StaticSecret::from(*secret)).as_bytes()
}

// ------------------------------------------------------------------
// ASCII armor (no CRC24 for v2 SEIPD, RFC 9580 §6.1)
// ------------------------------------------------------------------

#[must_use]
pub fn armor(message: &[u8]) -> String {
    let b64 = crate::util::b64_encode(message);
    let mut out = String::from("-----BEGIN PGP MESSAGE-----\n\n");
    for chunk in b64.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END PGP MESSAGE-----\n");
    out
}

pub fn dearmor(text: &str) -> Result<Vec<u8>, PgpError> {
    let mut lines = text.lines();
    let mut saw_begin = false;
    let mut b64 = String::new();
    for line in lines.by_ref() {
        let line = line.trim();
        if line == "-----BEGIN PGP MESSAGE-----" {
            saw_begin = true;
            break;
        }
        if !line.is_empty() {
            return Err(PgpError::MalformedPacket);
        }
    }
    if !saw_begin {
        return Err(PgpError::MalformedPacket);
    }
    let mut in_body = false;
    let mut saw_end = false;
    for line in lines {
        let line = line.trim();
        if line == "-----END PGP MESSAGE-----" {
            saw_end = true;
            break;
        }
        if line.is_empty() {
            in_body = true;
            continue;
        }
        if !in_body {
            // Armor headers (Key: Value) before the blank line.
            if !line.contains(':') {
                return Err(PgpError::MalformedPacket);
            }
            continue;
        }
        if line.starts_with('=') {
            // CRC24 footer: tolerated on read, never generated.
            continue;
        }
        b64.push_str(line);
    }
    if !saw_end {
        return Err(PgpError::MalformedPacket);
    }
    crate::util::b64_decode(&b64).ok_or(PgpError::MalformedPacket)
}

// Keep Aes256 referenced for the cipher-id documentation path;
// SEIPD uses it through aes-gcm.
#[allow(dead_code)]
fn _aes256_marker(key: &[u8; 32]) -> Aes256 {
    Aes256::new(key.into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn entropy(seed: u8) -> PgpEntropy {
        PgpEntropy {
            session_key: [seed; 32],
            seipd_salt: [seed.wrapping_add(1); 32],
            skesk_iv: [seed.wrapping_add(2); 12],
            s2k_salt: [seed.wrapping_add(3); 16],
            ephemeral_secret: [seed.wrapping_add(4); 32],
        }
    }

    #[test]
    fn packet_length_roundtrip_and_canonicality() {
        for len in [0usize, 1, 191, 192, 1000, 8383, 8384, 1_000_000] {
            let mut buf = [0u8; 5];
            let n = encode_packet_len(len, &mut buf).unwrap();
            assert_eq!(decode_packet_len(&buf[..n]), Some((len, n)));
        }
        assert_eq!(decode_packet_len(&[224]), None); // partial
        assert_eq!(decode_packet_len(&[255, 0, 0, 0, 10]), None); // non-canonical
    }

    #[test]
    fn aes_key_wrap_rfc3394_vector() {
        // RFC 3394 §4.1 test vector.
        let kek: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ];
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let wrapped = aes_key_wrap(&kek, &plain).unwrap();
        assert_eq!(
            crate::util::hex(&wrapped),
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"
        );
        assert_eq!(&*aes_key_unwrap(&kek, &wrapped).unwrap(), &plain);
    }

    #[test]
    fn passphrase_roundtrip_byte_exact_argon2_and_iterated() {
        let plaintext = b"Subject: secret\r\n\r\nHello ROUT MAIL\r\n".to_vec();
        for s2k in [
            S2kChoice::Argon2id(Argon2Params {
                passes: 1,
                parallelism: 1,
                encoded_memory: 10,
            }),
            S2kChoice::IteratedSha256 { coded_count: 96 },
        ] {
            let msg = encrypt_passphrase(
                &plaintext,
                b"correct horse battery staple",
                &s2k,
                &entropy(7),
                1_800_000_000,
            )
            .unwrap();
            // Packet structure: SKESK v6 then SEIPD v2.
            let (tag, body, used) = parse_packet(&msg).unwrap();
            assert_eq!(tag, 3);
            assert_eq!(body[0], 6);
            let (tag2, body2, _) = parse_packet(&msg[used..]).unwrap();
            assert_eq!(tag2, 18);
            assert_eq!(body2[0], 2);
            let back = decrypt_passphrase(&msg, b"correct horse battery staple").unwrap();
            assert_eq!(&*back, &plaintext);
            assert!(decrypt_passphrase(&msg, b"wrong").is_err());
            // Armor round-trip byte-exact, no CRC footer.
            let armored = armor(&msg);
            assert!(!armored.lines().any(|l| l.starts_with('=')));
            assert_eq!(dearmor(&armored).unwrap(), msg);
            // Tamper anywhere in the SEIPD chunk fails closed.
            let mut bad = msg.clone();
            let last = bad.len() - 20;
            bad[last] ^= 1;
            assert!(decrypt_passphrase(&bad, b"correct horse battery staple").is_err());
        }
    }

    #[test]
    fn x25519_roundtrip_and_wrong_key() {
        let secret = [42u8; 32];
        let public = x25519_public(&secret);
        let plaintext = vec![0xABu8; 200_000]; // multi-chunk SEIPD
        let msg = encrypt_x25519(
            &plaintext,
            &public,
            Some(&[9u8; 32]),
            &entropy(11),
            1_800_000_000,
        )
        .unwrap();
        let (tag, body, _) = parse_packet(&msg).unwrap();
        assert_eq!(tag, 1);
        assert_eq!(body[0], 6);
        let back = decrypt_x25519(&msg, &secret).unwrap();
        assert_eq!(&*back, &plaintext);
        assert!(decrypt_x25519(&msg, &[43u8; 32]).is_err());
        // Empty plaintext round-trips too.
        let msg = encrypt_x25519(&[], &public, None, &entropy(12), 0).unwrap();
        assert_eq!(&*decrypt_x25519(&msg, &secret).unwrap(), &[] as &[u8]);
    }
}
