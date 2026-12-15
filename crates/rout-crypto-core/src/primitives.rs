//! Real cryptographic primitives (feature `primitives`), consolidated
//! from the noble TS implementations that used to run live in the
//! crypto-enclave worker / server handlers.
//!
//! Every construction here is byte-compatible with the TS it replaces;
//! the unit tests pin noble-generated vectors (RVE1 KitchenSink KEM,
//! XChaCha20-Poly1305, AES-256-GCM, ML-DSA-65, Ed25519) so a silent
//! divergence breaks the build, not production data:
//!
//! - AEAD: XChaCha20-Poly1305 (`chacha20poly1305`), AES-256-GCM
//!   (`aes-gcm`, guest-vault/storage records) and AES-256-GCM-SIV
//!   (`aes-gcm-siv`, misuse-resistant AEAD for new seals).
//! - RVE1 hybrid KEM: ML-KEM-1024 (`ml-kem`, FIPS 203) + X25519
//!   (`x25519-dalek`) combined exactly like noble's KitchenSink:
//!   seed expansion SHAKE256(seed, 96) = mlkem-seed(64) || x25519(32);
//!   combiner HKDF-SHA-512 over
//!   `hybrid_prk || ss_mlkem || ss_x25519 || ct_mlkem || pk_mlkem ||
//!    ct_x25519 || pk_x25519 || label`, info `u16(32) || "shared_secret"`.
//!   Envelopes sealed by the old TS open here and vice versa.
//! - Signatures: Ed25519 (`ed25519-dalek`, `verify_strict`),
//!   ML-DSA-65 (`fips204`, FIPS 204, seed keygen + hedged signing with
//!   caller entropy), P-256 ECDSA (`p256`, DER + raw, prehash verify
//!   for CMS/TSA signatures).
//! - SHA-3 family (`sha3`): SHA3-256/512 + SHAKE256 (RVE1 expansion).
//!
//! The core owns no RNG: keygen/sealing/signing take caller entropy
//! (host CSPRNG through the WASM ABI), exactly like token minting.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::envelope::{EnvelopePrimitive, NONCE_LEN};
use crate::hash::{sha256, sha512};
use crate::secret::SecretBytes;

/// RVE1 suite label, identical to TS `RVE1_SUITE_LABEL`.
pub const RVE1_SUITE_LABEL: &str =
    "ROUT-RVE1-KitchenSink-KEM(ML-KEM-1024,X25519)-XOF(SHAKE256)-KDF(HKDF-SHA-512)";

/// ML-KEM-1024 encapsulation-key / ciphertext sizes (FIPS 203).
pub const MLKEM1024_PK_BYTES: usize = 1568;
/// ML-KEM-1024 ciphertext size.
pub const MLKEM1024_CT_BYTES: usize = 1568;
/// ML-DSA-65 public key / signature sizes (FIPS 204).
pub const MLDSA65_PK_BYTES: usize = 1952;
/// ML-DSA-65 signature size.
pub const MLDSA65_SIG_BYTES: usize = 3309;

// ------------------------------------------------------------------ SHA-3

/// SHA3-256 (FIPS 202).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    sha3::Sha3_256::digest(data).into()
}

/// SHA3-512 (FIPS 202).
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    use sha3::Digest;
    sha3::Sha3_512::digest(data).into()
}

/// SHAKE256 XOF output of `len` bytes (FIPS 202).
pub fn shake256(data: &[u8], len: usize) -> Vec<u8> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut hasher = sha3::Shake256::default();
    hasher.update(data);
    let mut reader = hasher.finalize_xof();
    let mut out = alloc::vec![0u8; len];
    reader.read(&mut out);
    out
}

// ------------------------------------------------------------------ AEAD

/// AEAD failure: one bucket, no oracle about which check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

/// XChaCha20-Poly1305 seal: ciphertext || 16-byte tag (noble layout).
pub fn xchacha_seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 seal cannot fail for in-bounds inputs")
}

/// XChaCha20-Poly1305 open; `Err` on any authentication failure.
pub fn xchacha_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    body: &[u8],
) -> Result<SecretBytes, AeadError> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(nonce.into(), Payload { msg: body, aad })
        .map(SecretBytes::new)
        .map_err(|_| AeadError)
}

/// AES-256-GCM seal (12-byte nonce): ciphertext || tag. Byte-identical
/// to WebCrypto `AES-GCM` and noble `gcm` (guest-vault records,
/// storage envelope, secretbox legacy format).
pub fn aes256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-256-GCM seal cannot fail for in-bounds inputs")
}

/// AES-256-GCM open; `Err` on any authentication failure.
pub fn aes256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &[u8],
) -> Result<SecretBytes, AeadError> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    cipher
        .decrypt(nonce.into(), Payload { msg: body, aad })
        .map(SecretBytes::new)
        .map_err(|_| AeadError)
}

/// AES-256-GCM-SIV seal (12-byte nonce, RFC 8452): misuse-resistant
/// AEAD — nonce reuse leaks only plaintext equality, never the key.
/// For new seals where a counter nonce cannot be guaranteed.
pub fn aes256_gcm_siv_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm_siv::Aes256GcmSiv::new(key.into());
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-256-GCM-SIV seal cannot fail for in-bounds inputs")
}

/// AES-256-GCM-SIV open; `Err` on any authentication failure.
pub fn aes256_gcm_siv_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &[u8],
) -> Result<SecretBytes, AeadError> {
    use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm_siv::Aes256GcmSiv::new(key.into());
    cipher
        .decrypt(nonce.into(), Payload { msg: body, aad })
        .map(SecretBytes::new)
        .map_err(|_| AeadError)
}

// ------------------------------------------------------------------ Ed25519

/// Ed25519 public key from a 32-byte seed (RFC 8032).
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Ed25519 sign with a 32-byte seed (deterministic, RFC 8032).
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed)
        .sign(message)
        .to_bytes()
}

/// Ed25519 `verify_strict`: rejects small-order A/R and non-canonical
/// S (stricter than noble ZIP-215; ROUT-minted proofs always pass).
pub fn ed25519_verify_strict(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
        .is_ok()
}

// ------------------------------------------------------------------ ML-DSA-65

/// ML-DSA-65 public key from a 32-byte seed (FIPS 204 KeyGen).
/// Byte-identical to noble `ml_dsa65.keygen(seed).publicKey`.
pub fn mldsa65_public_key(seed: &[u8; 32]) -> Vec<u8> {
    use fips204::traits::{KeyGen, SerDes};
    let (pk, _sk) = fips204::ml_dsa_65::KG::keygen_from_seed(seed);
    pk.into_bytes().to_vec()
}

/// ML-DSA-65 sign from seed with caller hedging entropy (32 bytes;
/// all-zero entropy = the deterministic FIPS 204 variant noble emits
/// with `extraEntropy: false`). Context is empty, like the CMS/PAdES
/// profile (RFC 9881).
pub fn mldsa65_sign(seed: &[u8; 32], entropy: &[u8; 32], message: &[u8]) -> Option<Vec<u8>> {
    use fips204::traits::{KeyGen, Signer};
    let (_pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(seed);
    sk.try_sign_with_seed(entropy, message, &[])
        .ok()
        .map(|sig| sig.to_vec())
}

/// ML-DSA-65 verify (empty context). Lengths are checked exactly:
/// 1952-byte key, 3309-byte signature.
pub fn mldsa65_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use fips204::traits::{SerDes, Verifier};
    if public_key.len() != MLDSA65_PK_BYTES || signature.len() != MLDSA65_SIG_BYTES {
        return false;
    }
    let Ok(pk_bytes) = <[u8; MLDSA65_PK_BYTES]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; MLDSA65_SIG_BYTES]>::try_from(signature) else {
        return false;
    };
    let Ok(pk) = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_bytes) else {
        return false;
    };
    pk.verify(message, &sig_bytes, &[])
}

// ------------------------------------------------------------------ P-256

/// P-256 ECDSA verify over a precomputed digest (CMS/TSA shape:
/// the digest algorithm is bound by the SignerInfo, the signature is
/// DER `SEQUENCE { r, s }`). Public key is SEC 1 (compressed or
/// uncompressed). Low-S is not required for verification of external
/// signatures; r/s range is enforced by the crate.
pub fn p256_verify_digest(public_key_sec1: &[u8], digest: &[u8], signature_der: &[u8]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_sec1) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::Signature::from_der(signature_der) else {
        return false;
    };
    key.verify_prehash(digest, &sig).is_ok()
}

/// P-256 ECDSA verify over a message with SHA-256 (raw r||s or DER).
pub fn p256_verify_sha256(public_key_sec1: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_sec1) else {
        return false;
    };
    let sig = if signature.len() == 64 {
        match <[u8; 64]>::try_from(signature) {
            Ok(raw) => p256::ecdsa::Signature::from_bytes(&raw.into()),
            Err(_) => return false,
        }
    } else {
        p256::ecdsa::Signature::from_der(signature)
    };
    match sig {
        Ok(sig) => key.verify(message, &sig).is_ok(),
        Err(_) => false,
    }
}

/// P-256 public key (SEC 1 uncompressed) from a 32-byte scalar.
/// `None` for an out-of-range scalar (0 or >= n) — never reduced.
pub fn p256_public_key(secret: &[u8; 32]) -> Option<Vec<u8>> {
    let key = p256::ecdsa::SigningKey::from_bytes(secret.into()).ok()?;
    Some(key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
}

/// P-256 ECDSA sign (RFC 6979 deterministic, SHA-256, low-S, DER).
pub fn p256_sign_sha256_der(secret: &[u8; 32], message: &[u8]) -> Option<Vec<u8>> {
    use p256::ecdsa::signature::Signer;
    let key = p256::ecdsa::SigningKey::from_bytes(secret.into()).ok()?;
    let sig: p256::ecdsa::Signature = key.sign(message);
    Some(sig.to_der().as_bytes().to_vec())
}

// ------------------------------------------------------------------ RVE1 KEM

fn hmac_sha512(key: &[u8], message_parts: &[&[u8]]) -> [u8; 64] {
    use sha2::Digest;
    let mut block = [0u8; 128];
    if key.len() > 128 {
        block[..64].copy_from_slice(&sha512(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 128];
    let mut opad = [0u8; 128];
    for i in 0..128 {
        ipad[i] = block[i] ^ 0x36;
        opad[i] = block[i] ^ 0x5c;
    }
    block.zeroize();
    let mut inner = sha2::Sha512::new();
    inner.update(ipad);
    for part in message_parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    ipad.zeroize();
    let mut outer = sha2::Sha512::new();
    outer.update(opad);
    outer.update(inner_hash);
    opad.zeroize();
    outer.finalize().into()
}

/// KitchenSink combiner (noble `createKitchenSink` with SHA-512):
/// HKDF extract (zero salt) over `hybrid_prk || ss0 || ss1 || ct0 ||
/// pk0 || ct1 || pk1 || label`, expand info `u16be(32) ||
/// "shared_secret"`, 32-byte output.
fn kitchen_sink_combine(
    ss_mlkem: &[u8],
    ss_x25519: &[u8],
    ct_mlkem: &[u8],
    pk_mlkem: &[u8],
    ct_x25519: &[u8],
    pk_x25519: &[u8],
) -> SecretBytes {
    let prk = hmac_sha512(
        &[0u8; 64],
        &[
            b"hybrid_prk",
            ss_mlkem,
            ss_x25519,
            ct_mlkem,
            pk_mlkem,
            ct_x25519,
            pk_x25519,
            RVE1_SUITE_LABEL.as_bytes(),
        ],
    );
    let mut info = [0u8; 2 + 13];
    info[..2].copy_from_slice(&32u16.to_be_bytes());
    info[2..].copy_from_slice(b"shared_secret");
    let okm = hmac_sha512(&prk, &[&info, &[1u8]]);
    let mut prk = prk;
    prk.zeroize();
    SecretBytes::new(okm[..32].to_vec())
}

/// Expand the 32-byte RVE1 secret seed into (mlkem seed 64, x25519
/// secret 32) via SHAKE256 — noble `expandSeedXof(shake256)`.
fn expand_seed(seed: &[u8; 32]) -> (SecretBytes, SecretBytes) {
    let expanded = shake256(seed, 96);
    let (mlkem, x) = expanded.split_at(64);
    let pair = (
        SecretBytes::new(mlkem.to_vec()),
        SecretBytes::new(x.to_vec()),
    );
    let mut expanded = expanded;
    expanded.zeroize();
    pair
}

/// RVE1 recipient public key (ML-KEM-1024 pk 1568 || X25519 pk 32)
/// from the 32-byte secret seed. Byte-identical to noble.
pub fn rve1_public_key(seed: &[u8; 32]) -> Vec<u8> {
    use ml_kem::{DecapsulationKey, KeyExport};
    let (mlkem_seed, x_secret) = expand_seed(seed);
    let dk = DecapsulationKey::<ml_kem::MlKem1024>::from_seed(
        mlkem_seed.expose().try_into().expect("64-byte mlkem seed"),
    );
    let mut pk = dk.encapsulation_key().to_bytes().to_vec();
    let x = x25519_dalek::StaticSecret::from(
        <[u8; 32]>::try_from(x_secret.expose()).expect("32-byte x25519 secret"),
    );
    pk.extend_from_slice(x25519_dalek::PublicKey::from(&x).as_bytes());
    pk
}

/// The production [`EnvelopePrimitive`]: KitchenSink ML-KEM-1024 +
/// X25519 KEM and XChaCha20-Poly1305, byte-compatible with the noble
/// TS envelope (`pqc-envelope.ts`) it replaces.
pub struct Rve1Primitive;

impl EnvelopePrimitive for Rve1Primitive {
    fn encapsulate(
        &self,
        recipient_public_key: &[u8],
        entropy: &[u8; 64],
    ) -> Option<(Vec<u8>, SecretBytes)> {
        use ml_kem::{EncapsulationKey, KeyExport};
        if recipient_public_key.len() != MLKEM1024_PK_BYTES + 32 {
            return None;
        }
        let (pk_mlkem, pk_x) = recipient_public_key.split_at(MLKEM1024_PK_BYTES);
        let ek = EncapsulationKey::<ml_kem::MlKem1024>::new(pk_mlkem.try_into().ok()?).ok()?;
        // entropy = mlkem m (32) || x25519 ephemeral secret (32),
        // noble msgCoder order.
        let (m, eph) = entropy.split_at(32);
        let (ct_mlkem, ss_mlkem) = ek.encapsulate_deterministic(m.try_into().ok()?);
        let eph_secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(eph).ok()?);
        let ct_x = x25519_dalek::PublicKey::from(&eph_secret);
        let peer = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(pk_x).ok()?);
        let ss_x = eph_secret.diffie_hellman(&peer);
        // Low-order peer point: noble throws on the all-zero secret;
        // refuse identically instead of sealing under a known key.
        if !ss_x.was_contributory() {
            return None;
        }
        let shared = kitchen_sink_combine(
            &ss_mlkem,
            ss_x.as_bytes(),
            &ct_mlkem,
            pk_mlkem,
            ct_x.as_bytes(),
            pk_x,
        );
        let mut ct = ct_mlkem.to_vec();
        ct.extend_from_slice(ct_x.as_bytes());
        let _ = ek.to_bytes();
        Some((ct, shared))
    }

    fn decapsulate(&self, kem_ciphertext: &[u8], secret_key: &[u8]) -> SecretBytes {
        use ml_kem::{Decapsulate, DecapsulationKey, KeyExport};
        // Caller (open_envelope) guarantees shapes; on any deviation
        // return a fixed unrelated secret so the AEAD tag rejects —
        // implicit rejection, no oracle.
        let fallback = || SecretBytes::new(sha256(b"rout.rve1.invalid").to_vec());
        let Ok(seed) = <[u8; 32]>::try_from(secret_key) else {
            return fallback();
        };
        if kem_ciphertext.len() != MLKEM1024_CT_BYTES + 32 {
            return fallback();
        }
        let (ct_mlkem, ct_x) = kem_ciphertext.split_at(MLKEM1024_CT_BYTES);
        let (mlkem_seed, x_secret) = expand_seed(&seed);
        let dk = DecapsulationKey::<ml_kem::MlKem1024>::from_seed(
            mlkem_seed.expose().try_into().expect("64-byte mlkem seed"),
        );
        let pk_mlkem = dk.encapsulation_key().to_bytes();
        let ss_mlkem = dk.decapsulate(ct_mlkem.try_into().expect("1568-byte ct"));
        let x = x25519_dalek::StaticSecret::from(
            <[u8; 32]>::try_from(x_secret.expose()).expect("32-byte x25519 secret"),
        );
        let pk_x = x25519_dalek::PublicKey::from(&x);
        let peer =
            x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(ct_x).expect("32-byte x25519 ct"));
        let ss_x = x.diffie_hellman(&peer);
        // A low-order ephemeral point yields the all-zero secret;
        // noble decapsulate throws there, the envelope then fails as
        // Invalid. Returning the combiner output over the zero
        // secret would still fail the AEAD tag (sealer refused), but
        // keep the failure indistinguishable and explicit.
        if !ss_x.was_contributory() {
            return fallback();
        }
        kitchen_sink_combine(
            &ss_mlkem,
            ss_x.as_bytes(),
            ct_mlkem,
            &pk_mlkem,
            ct_x,
            pk_x.as_bytes(),
        )
    }

    fn public_key_of(&self, secret_key: &[u8]) -> Vec<u8> {
        match <[u8; 32]>::try_from(secret_key) {
            Ok(seed) => rve1_public_key(&seed),
            Err(_) => Vec::new(),
        }
    }

    fn aead_seal(
        &self,
        shared_secret: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let key: [u8; 32] = shared_secret.try_into().expect("32-byte shared secret");
        xchacha_seal(&key, nonce, aad, plaintext)
    }

    fn aead_open(
        &self,
        shared_secret: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        body: &[u8],
    ) -> Option<Vec<u8>> {
        let key: [u8; 32] = shared_secret.try_into().ok()?;
        xchacha_open(&key, nonce, aad, body)
            .ok()
            .map(|pt| pt.expose().to_vec())
    }
}

/// Create a DPoP proof (RFC 9449, EdDSA/OKP), byte-compatible with
/// TS `createDpopProof`: header `{typ,alg,jwk{kty,crv,x}}`, claims
/// `{jti,htm,htu,iat[,ath]}` in that key order, `htu` normalised,
/// method uppercased. `jti` is caller-supplied (host CSPRNG).
/// Returns `None` for a malformed URL/jti/method.
pub fn dpop_create_proof(
    seed: &[u8; 32],
    method: &str,
    url: &str,
    now_seconds: i64,
    access_token: Option<&str>,
    jti: &str,
) -> Option<alloc::string::String> {
    use alloc::format;
    if method.is_empty()
        || method.len() > 16
        || !method.bytes().all(|b| b.is_ascii_alphabetic())
        || !(16..=128).contains(&jti.len())
        || !jti
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let htu = crate::dpop_verify::normalize_htu(url)?;
    if htu.contains('"') {
        return None;
    }
    let x = crate::hash::base64url_encode(&ed25519_public_key(seed));
    let header = crate::hash::base64url_encode(
        format!(
            "{{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\"}}}}"
        )
        .as_bytes(),
    );
    let ath = match access_token {
        Some(token) => format!(
            ",\"ath\":\"{}\"",
            crate::dpop_verify::access_token_hash(token)
        ),
        None => alloc::string::String::new(),
    };
    // htu/jti/method are charset-validated above (normalize_htu
    // refuses quotes/backslashes/non-ASCII), so no JSON escaping
    // can be smuggled through them.
    let payload = crate::hash::base64url_encode(
        format!(
            "{{\"jti\":\"{jti}\",\"htm\":\"{}\",\"htu\":\"{htu}\",\"iat\":{now_seconds}{ath}}}",
            method.to_ascii_uppercase()
        )
        .as_bytes(),
    );
    let signing_input = format!("{header}.{payload}");
    let signature = ed25519_sign(seed, signing_input.as_bytes());
    Some(format!(
        "{signing_input}.{}",
        crate::hash::base64url_encode(&signature)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn sha3_vectors() {
        // FIPS 202 known answers for "".
        assert_eq!(
            crate::hash::hex_encode(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            crate::hash::hex_encode(&shake256(b"", 32)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn aead_noble_vectors() {
        // Generated with @noble/ciphers (key 00..1f, nonce 40..57,
        // aad "aad", plaintext "hello rout").
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce24: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let body = xchacha_seal(&key, &nonce24, b"aad", b"hello rout");
        assert_eq!(
            crate::hash::hex_encode(&body),
            "bc5c691cbfc00b79fa8012fa14f18aaf84fa441b6bce1c97fcfd"
        );
        assert_eq!(
            xchacha_open(&key, &nonce24, b"aad", &body)
                .unwrap()
                .expose(),
            b"hello rout"
        );
        let nonce12: [u8; 12] = nonce24[..12].try_into().unwrap();
        let gcm_body = aes256_gcm_seal(&key, &nonce12, b"aad", b"hello rout");
        assert_eq!(
            crate::hash::hex_encode(&gcm_body),
            "8adcc24f491cf56cb8b0d9329d953d8c38268b4affc6d70c0593"
        );
        assert_eq!(
            aes256_gcm_open(&key, &nonce12, b"aad", &gcm_body)
                .unwrap()
                .expose(),
            b"hello rout"
        );
        // GCM-SIV roundtrip + tamper + nonce-reuse shape.
        let siv = aes256_gcm_siv_seal(&key, &nonce12, b"aad", b"hello rout");
        assert_eq!(
            aes256_gcm_siv_open(&key, &nonce12, b"aad", &siv)
                .unwrap()
                .expose(),
            b"hello rout"
        );
        let mut tampered = siv.clone();
        tampered[0] ^= 1;
        assert!(aes256_gcm_siv_open(&key, &nonce12, b"aad", &tampered).is_err());
        assert!(xchacha_open(&key, &nonce24, b"wrong", &body).is_err());
    }

    #[test]
    fn ed25519_noble_vector() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        assert_eq!(
            crate::hash::hex_encode(&ed25519_public_key(&seed)),
            "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
        );
        let sig = ed25519_sign(&seed, b"rout");
        assert_eq!(
            crate::hash::hex_encode(&sig),
            "6d7f808a4c30c2a49492afbbead18cb823387d58cdec45dc98f334dd85eafd65d86331ab1d6b4b49da079efd3854312bcd26df7ef5d55251fa4d19fade4e0f0b"
        );
        assert!(ed25519_verify_strict(
            &ed25519_public_key(&seed),
            b"rout",
            &sig
        ));
        assert!(!ed25519_verify_strict(
            &ed25519_public_key(&seed),
            b"rout!",
            &sig
        ));
    }

    #[test]
    fn mldsa65_noble_vector() {
        // noble ml_dsa65.keygen(seed 0x11*32), sign extraEntropy:false.
        let seed = [0x11u8; 32];
        let pk = mldsa65_public_key(&seed);
        assert_eq!(pk.len(), MLDSA65_PK_BYTES);
        assert_eq!(
            crate::hash::hex_encode(&sha256(&pk)),
            "0575d15a041b8b573635522018f2d25d0cc1c1d6d5295da66c52e12bc29402fc"
        );
        let sig = mldsa65_sign(&seed, &[0u8; 32], b"rout pades").unwrap();
        assert_eq!(sig.len(), MLDSA65_SIG_BYTES);
        assert_eq!(
            crate::hash::hex_encode(&sha256(&sig)),
            "e37c335fa3268667beb54a66a2e5a9776f95c9b4e69171a54851a31fe55b078c",
            "deterministic ML-DSA signature must match noble byte-for-byte"
        );
        assert!(mldsa65_verify(&pk, b"rout pades", &sig));
        assert!(!mldsa65_verify(&pk, b"rout pades!", &sig));
    }

    #[test]
    fn p256_roundtrip_and_digest_verify() {
        let secret: [u8; 32] = core::array::from_fn(|i| (i + 3) as u8);
        let pk = p256_public_key(&secret).unwrap();
        assert_eq!(pk.len(), 65);
        let der = p256_sign_sha256_der(&secret, b"rout cms").unwrap();
        assert!(p256_verify_sha256(&pk, b"rout cms", &der));
        assert!(p256_verify_digest(&pk, &sha256(b"rout cms"), &der));
        assert!(!p256_verify_sha256(&pk, b"rout cms!", &der));
        assert!(p256_public_key(&[0u8; 32]).is_none());
    }

    #[test]
    fn rve1_kem_noble_vector() {
        // noble KitchenSink: seed 00..1f, encapsulate randomness
        // a0..df. Public key + shared secret pinned by SHA-256.
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let pk = rve1_public_key(&seed);
        assert_eq!(pk.len(), 1600);
        assert_eq!(
            crate::hash::hex_encode(&sha256(&pk)),
            "2c465bf2b86ae50db4b6caa4e125c8aa50497016c744b3ec07b8fba4e882963f"
        );
        let entropy: [u8; 64] = core::array::from_fn(|i| 0xa0 + i as u8);
        let prim = Rve1Primitive;
        let (ct, ss) = prim.encapsulate(&pk, &entropy).unwrap();
        assert_eq!(ct.len(), 1600);
        assert_eq!(
            crate::hash::hex_encode(ss.expose()),
            "97d847f8a70d90199164bb943677e08624841a4d6a8d1238a3df06b9a69dd999"
        );
        let ss2 = prim.decapsulate(&ct, &seed);
        assert_eq!(ss.expose(), ss2.expose());
        // Tampered ct decapsulates to an unrelated secret (implicit
        // rejection), never an error oracle.
        let mut bad = ct.clone();
        bad[10] ^= 1;
        assert_ne!(prim.decapsulate(&bad, &seed).expose(), ss.expose());
        // Low-order X25519 recipient key refused at seal time.
        let mut bad_pk = pk.clone();
        bad_pk[1568..].copy_from_slice(&[0u8; 32]);
        assert!(prim.encapsulate(&bad_pk, &entropy).is_none());
        let _ = unhex("00");
        let _ = vec![0u8; 0];
    }
}
