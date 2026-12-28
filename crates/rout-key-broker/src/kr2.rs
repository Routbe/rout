//! kr2 suite s1 (AES-256-GCM-SIV + CMT-4 committing tag), the Rust
//! Key-Broker implementation of `docs/security/KR2-S1-WIRE-FORMAT.md`
//! (PR #345). Bit-identical with the TypeScript reference and the
//! independent Python generator: all three reproduce the same golden
//! vectors (`ci/keyring-vectors.json`, byte-identical copy of
//! `src/lib/crypto/keyring-vectors.json`, synthetic material only).
//!
//! Production rule (hard): kr2 s1 sealing AND opening happen ONLY
//! here, in the Rust broker, never with pure-JS AES in V8
//! (`@noble/ciphers` is table-based, not constant-time, no
//! AES-NI). The TypeScript APIs route through the typed kr2 zone
//! RPC (src/ipc.rs, PR #345 client) and throw without a broker;
//! the TS deterministic core is conformance-only. The socket ops
//! allowlist (slot, purpose, context template / AAD prefix) from
//! the provisioning bundle -- never a generic seal/open oracle
//! with caller-supplied material, and never a caller-chosen
//! nonce: production seals draw it from the OS CSPRNG here.
//!
//! Hardware AES is mandatory, fail-closed: seal/open refuse unless
//! `aes::hardware_accelerated()` (AES-NI/VAES on x86_64, ARMv8 AES
//! on aarch64). The constant-time software fallback of the `aes`
//! crate is deliberately never used for production kr2 material.
//! Derived keys live in `Zeroizing` buffers; the AES key schedule
//! zeroizes on drop (`aes`/`aes-gcm-siv` `zeroize` features); the
//! committing tag is compared in constant time (`subtle`) before
//! the base AEAD runs. Long-lived material itself belongs in the
//! broker's mlock'ed, dumpable=0 key page (see `main.rs`), never in
//! the app process environment once a kr2 zone is wired.
#![forbid(unsafe_code)]

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kid {
    V1,
    V2,
}
impl Kid {
    pub fn as_str(self) -> &'static str {
        match self {
            Kid::V1 => "v1",
            Kid::V2 => "v2",
        }
    }
    fn parse(s: &str) -> Result<Self, &'static str> {
        match s {
            "v1" => Ok(Kid::V1),
            "v2" => Ok(Kid::V2),
            _ => Err("unknown kid"),
        }
    }
    pub fn from_byte(b: u8) -> Result<Self, &'static str> {
        match b {
            1 => Ok(Kid::V1),
            2 => Ok(Kid::V2),
            _ => Err("unknown kid byte"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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
    pub fn from_byte(b: u8) -> Result<Self, &'static str> {
        match b {
            1 => Ok(Padding::Padme),
            2 => Ok(Padding::Fixed),
            _ => Err("unknown padding byte"),
        }
    }
}

/// Mandatory context binding, fixed field order (see wire spec).
#[derive(Clone, Copy)]
pub struct Kr2Context<'a> {
    pub schema_ver: u32,
    pub table: &'a str,
    pub column: &'a str,
    pub row_id: &'a str,
    pub subject_id: &'a str,
    /// Must equal the derivation purpose label.
    pub purpose: &'a str,
}

pub struct Sealed {
    pub ciphertext: String,
    pub iv: String,
    pub kid: Kid,
}

/// True only when AES runs on hardware instructions on this CPU.
pub fn hardware_aes_available() -> bool {
    aes::hardware_accelerated()
}

fn require_hardware_aes() -> Result<(), &'static str> {
    if hardware_aes_available() {
        Ok(())
    } else {
        Err("hardware AES unavailable; refusing software AES for kr2 s1")
    }
}

fn lp(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn valid_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.contains('\0')
}

/// Canonical free-form AAD: domain || lp(kid) || lp(label) || lp(aad).
pub fn free_form_aad(kid: Kid, purpose_label: &str, aad: &str) -> Vec<u8> {
    let mut out = b"rout-kr2-s1-aad".to_vec();
    lp(&mut out, kid.as_str().as_bytes());
    lp(&mut out, purpose_label.as_bytes());
    lp(&mut out, aad.as_bytes());
    out
}

/// Canonical context AAD (ctx-v2, suite field bound in).
pub fn context_aad(kid: Kid, padding: Padding, ctx: &Kr2Context) -> Result<Vec<u8>, &'static str> {
    if ctx.schema_ver == 0
        || ![
            ctx.table,
            ctx.column,
            ctx.row_id,
            ctx.subject_id,
            ctx.purpose,
        ]
        .iter()
        .all(|f| valid_field(f))
    {
        return Err("invalid kr2 context");
    }
    let mut out = b"rout-kr2-ctx-v2".to_vec();
    for field in [
        kid.as_str(),
        "s1",
        ctx.purpose,
        padding.as_str(),
        &ctx.schema_ver.to_string(),
        ctx.table,
        ctx.column,
        ctx.row_id,
        ctx.subject_id,
    ] {
        lp(&mut out, field.as_bytes());
    }
    Ok(out)
}

fn padme_length(n: usize) -> usize {
    if n <= 1 {
        return n;
    }
    let exponent = usize::BITS - 1 - n.leading_zeros();
    let significant = if exponent == 0 {
        1
    } else {
        exponent.ilog2() as usize + 1
    };
    let last_bits = exponent as usize - significant;
    if last_bits == 0 {
        return n;
    }
    let mask = (1usize << last_bits) - 1;
    (n + mask) & !mask
}

fn padded_length(framed: usize, padding: Padding) -> Option<usize> {
    match padding {
        Padding::Fixed => [256, 1024, 4096, 16384, 65536]
            .into_iter()
            .find(|bucket| *bucket >= framed),
        Padding::Padme => Some(padme_length(framed).max(64)),
    }
}

/// Frame inside the AEAD plaintext: u32be(len) || utf8 || zero pad
/// to the canonical bucket for the column's fixed padding mode.
pub fn frame_plaintext(plaintext: &str, padding: Padding) -> Result<Vec<u8>, &'static str> {
    let body = plaintext.as_bytes();
    let total = padded_length(4 + body.len(), padding).ok_or("plaintext above largest bucket")?;
    let mut framed = vec![0u8; total];
    framed[..4].copy_from_slice(&(body.len() as u32).to_be_bytes());
    framed[4..4 + body.len()].copy_from_slice(body);
    Ok(framed)
}

/// Pure canonical-unpad gate (frame len + length prefix ->
/// plaintext len), extracted for Kani; zero-pad/UTF-8 checks
/// stay in `unframe_plaintext`, fuzz-covered.
fn unframe_gate(framed_len: usize, len_prefix: u32, padding: Padding) -> Option<usize> {
    if framed_len < 4 {
        return None;
    }
    let len = len_prefix as usize;
    let total = 4usize.checked_add(len)?;
    if len > framed_len - 4 || padded_length(total, padding) != Some(framed_len) {
        return None;
    }
    Some(len)
}

fn unframe_plaintext(framed: &[u8], padding: Padding) -> Result<String, &'static str> {
    if framed.len() < 4 {
        return Err("frame too short");
    }
    let len_prefix = u32::from_be_bytes(framed[..4].try_into().unwrap());
    let len =
        unframe_gate(framed.len(), len_prefix, padding).ok_or("non-canonical frame bucket")?;
    if framed[4 + len..].iter().any(|b| *b != 0) {
        return Err("non-zero padding");
    }
    String::from_utf8(framed[4..4 + len].to_vec()).map_err(|_| "invalid utf-8")
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    Zeroizing::new(outer.finalize().into())
}

/// Blind-index candidate, byte-identical to the TypeScript pepper
/// path (`hmacHex` in src/lib/crypto/keyring.ts): HMAC-SHA256 with
/// key bytes `"{hash_label}-{kid}:{material}"` over the preimage,
/// lowercase hex. Legacy stored hashes use exactly this form, so
/// the broker must reproduce it, not invent a new label, or
/// dual-lookup misses every pre-rotation row. Material that is
/// not UTF-8 has no legacy TS hash and refuses.
pub fn blind_index_hex(
    material: &[u8],
    kid: Kid,
    hash_label: &str,
    preimage: &str,
) -> Result<String, &'static str> {
    if material.len() < 32 || !valid_field(hash_label) || preimage.is_empty() {
        return Err("blind-index material/label/preimage invalid");
    }
    let material = std::str::from_utf8(material).map_err(|_| "blind-index material not utf-8")?;
    let key = format!("{hash_label}-{}:{material}", kid.as_str());
    let mac = hmac_sha256(key.as_bytes(), &[preimage.as_bytes()]);
    Ok(mac.iter().map(|b| format!("{b:02x}")).collect())
}

/// K = HKDF-SHA256(ikm=material, salt="rout-kr2-s1",
/// info="rout-kr2-s1-key" || lp(label) || lp(kid), L=32).
fn derive_key(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if material.len() < 32 || !valid_field(purpose_label) {
        return Err("kr2 material/purpose invalid");
    }
    let prk = hmac_sha256(b"rout-kr2-s1", &[material]);
    let mut info = b"rout-kr2-s1-key".to_vec();
    lp(&mut info, purpose_label.as_bytes());
    lp(&mut info, kid.as_str().as_bytes());
    // L=32 = one HKDF block: T(1) = HMAC(PRK, info || 0x01).
    Ok(hmac_sha256(&*prk, &[&info, &[1]]))
}

fn commitment(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], base_ct: &[u8]) -> [u8; 32] {
    let mut buf = b"rout-kr2-s1-commit".to_vec();
    lp(&mut buf, key);
    lp(&mut buf, nonce);
    lp(&mut buf, aad);
    lp(&mut buf, base_ct);
    Sha256::digest(&buf).into()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return Err("bad base64 length");
    }
    let val = |c: u8| -> Result<u32, &'static str> {
        Ok(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("bad base64 character"),
        })
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && chunk[4 - pad..].iter().any(|c| *c != b'=')) {
            return Err("bad base64 padding");
        }
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            if *c != b'=' {
                n |= val(*c)? << (18 - 6 * i);
            }
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    // Canonical only: re-encoding must reproduce the input exactly.
    if b64_encode(&out) != s {
        return Err("non-canonical base64");
    }
    Ok(out)
}

/// Deterministic core: same input, same wire value. Exists for the
/// golden vectors and as the broker-internal seal primitive; a
/// production caller inside the broker must supply a fresh CSPRNG
/// nonce per seal and must never accept one from an RPC peer.
fn seal_body(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    aad: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    require_hardware_aes()?;
    let key = derive_key(material, kid, purpose_label)?;
    let cipher = Aes256GcmSiv::new_from_slice(&*key).map_err(|_| "bad key length")?;
    let base_ct = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "gcm-siv seal failed")?;
    let mut body = base_ct.clone();
    body.extend_from_slice(&commitment(&key, nonce, aad, &base_ct));
    Ok(body)
}

fn open_body(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    aad: &[u8],
    ciphertext: &str,
    iv: &str,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    require_hardware_aes()?;
    let rest = ciphertext.strip_prefix("kr2.").ok_or("not a kr2 value")?;
    let (kid_str, body_b64) = rest
        .split_once(".s1.")
        .ok_or("not a kr2 s1 value (pre-s1 is open-only in TS, never here)")?;
    if Kid::parse(kid_str)? != kid {
        return Err("kid mismatch");
    }
    let body = b64_decode(body_b64)?;
    let nonce_bytes = b64_decode(iv)?;
    let nonce: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| "nonce must be 12 bytes")?;
    if body.len() < 48 {
        return Err("body too short");
    }
    let (base_ct, tag) = body.split_at(body.len() - 32);
    let key = derive_key(material, kid, purpose_label)?;
    // Committing tag first, constant time, before any decryption.
    let expected = commitment(&key, &nonce, aad, base_ct);
    if expected.ct_eq(tag).unwrap_u8() != 1 {
        return Err("committing tag mismatch");
    }
    let cipher = Aes256GcmSiv::new_from_slice(&*key).map_err(|_| "bad key length")?;
    let plaintext = cipher
        .decrypt(&Nonce::from(nonce), Payload { msg: base_ct, aad })
        .map_err(|_| "gcm-siv open failed")?;
    Ok(Zeroizing::new(plaintext))
}

fn make_sealed(kid: Kid, nonce: &[u8; 12], body: &[u8]) -> Sealed {
    Sealed {
        ciphertext: format!("kr2.{}.s1.{}", kid.as_str(), b64_encode(body)),
        iv: b64_encode(nonce),
        kid,
    }
}

/// Free-form seal (deterministic nonce; see `seal_body` warning).
pub fn seal_free_form_deterministic(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    aad: &str,
    nonce: &[u8; 12],
    plaintext: &str,
) -> Result<Sealed, &'static str> {
    let body = seal_body(
        material,
        kid,
        purpose_label,
        &free_form_aad(kid, purpose_label, aad),
        nonce,
        plaintext.as_bytes(),
    )?;
    Ok(make_sealed(kid, nonce, &body))
}

pub fn open_free_form(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    aad: &str,
    ciphertext: &str,
    iv: &str,
) -> Result<String, &'static str> {
    let pt = open_body(
        material,
        kid,
        purpose_label,
        &free_form_aad(kid, purpose_label, aad),
        ciphertext,
        iv,
    )?;
    String::from_utf8(pt.to_vec()).map_err(|_| "invalid utf-8")
}

/// Context seal (deterministic nonce; see `seal_body` warning).
/// `ctx.purpose` must equal `purpose_label`.
pub fn seal_context_deterministic(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    padding: Padding,
    ctx: &Kr2Context,
    nonce: &[u8; 12],
    plaintext: &str,
) -> Result<Sealed, &'static str> {
    if ctx.purpose != purpose_label {
        return Err("context purpose != derivation label");
    }
    let framed = Zeroizing::new(frame_plaintext(plaintext, padding)?);
    let body = seal_body(
        material,
        kid,
        purpose_label,
        &context_aad(kid, padding, ctx)?,
        nonce,
        &framed,
    )?;
    Ok(make_sealed(kid, nonce, &body))
}

/// Production free-form seal: nonce drawn from the OS CSPRNG
/// inside the broker, never supplied by an RPC peer. Two seals of
/// the same tuple therefore differ (no tuple-equality leak).
pub fn seal_free_form(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    aad: &str,
    plaintext: &str,
) -> Result<Sealed, &'static str> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| "os csprng failed; refusing to seal")?;
    seal_free_form_deterministic(material, kid, purpose_label, aad, &nonce, plaintext)
}

/// Production context seal: broker-drawn CSPRNG nonce, as above.
pub fn seal_context(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    padding: Padding,
    ctx: &Kr2Context,
    plaintext: &str,
) -> Result<Sealed, &'static str> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| "os csprng failed; refusing to seal")?;
    seal_context_deterministic(
        material,
        kid,
        purpose_label,
        padding,
        ctx,
        &nonce,
        plaintext,
    )
}

pub fn open_context(
    material: &[u8],
    kid: Kid,
    purpose_label: &str,
    padding: Padding,
    ctx: &Kr2Context,
    ciphertext: &str,
    iv: &str,
) -> Result<String, &'static str> {
    if ctx.purpose != purpose_label {
        return Err("context purpose != derivation label");
    }
    let framed = open_body(
        material,
        kid,
        purpose_label,
        &context_aad(kid, padding, ctx)?,
        ciphertext,
        iv,
    )?;
    unframe_plaintext(&framed, padding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    const VECTORS: &str = include_str!("../ci/keyring-vectors.json");
    // SHA-256 of the byte-identical vectors file shared with
    // src/lib/crypto/keyring-vectors.json (PR #345). Any drift
    // between the TS/Python/Rust copies fails here first.
    const VECTORS_SHA256: &str = "cbf926760b820d0b9113f308c1378d897ed993e22e4e0e8a0db4e941a6fec671";

    fn field<'a>(chunk: &'a str, key: &str) -> &'a str {
        let needle = format!("\"{key}\": \"");
        let start = chunk.find(&needle).unwrap_or_else(|| panic!("field {key}")) + needle.len();
        let end = chunk[start..].find('"').unwrap() + start;
        &chunk[start..end]
    }
    fn unhex_vec(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hardware_aes_required_and_present() {
        // Fail loudly on a runner without AES-NI/ARM AES instead of
        // silently proving the software fallback: production kr2
        // sealing must refuse there (require_hardware_aes).
        assert!(
            hardware_aes_available(),
            "no hardware AES on this machine; kr2 s1 must refuse, not fall back"
        );
    }

    #[test]
    fn golden_vectors_bit_identical_with_ts_and_python() {
        assert_eq!(hex(&crate::sha256(VECTORS.as_bytes())), VECTORS_SHA256);
        let chunks: Vec<&str> = VECTORS.split("\"name\": \"").skip(1).collect();
        assert_eq!(chunks.len(), 5, "expected exactly the 5 shared vectors");
        for chunk in chunks {
            let name = &chunk[..chunk.find('"').unwrap()];
            let material = field(chunk, "material");
            let kid = Kid::parse(field(chunk, "kid")).unwrap();
            let label = field(chunk, "purpose_label");
            let nonce: [u8; 12] = unhex_vec(field(chunk, "nonce_hex")).try_into().unwrap();
            let plaintext = field(chunk, "plaintext_utf8");
            let (aad, framed) = if field(chunk, "kind") == "context" {
                let padding = match field(chunk, "padding") {
                    "padme" => Padding::Padme,
                    "fixed" => Padding::Fixed,
                    other => panic!("{name}: padding {other}"),
                };
                let schema: u32 = chunk
                    .split("\"schemaVer\": ")
                    .nth(1)
                    .unwrap()
                    .split(',')
                    .next()
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let ctx = Kr2Context {
                    schema_ver: schema,
                    table: field(chunk, "table"),
                    column: field(chunk, "column"),
                    row_id: field(chunk, "rowId"),
                    subject_id: field(chunk, "subjectId"),
                    purpose: field(chunk, "purpose"),
                };
                let framed = frame_plaintext(plaintext, padding).unwrap();
                assert_eq!(
                    hex(&framed),
                    field(chunk, "framed_plaintext_hex"),
                    "{name} frame"
                );
                let aad = context_aad(kid, padding, &ctx).unwrap();
                // Open direction through the public context API.
                let opened = open_context(
                    material.as_bytes(),
                    kid,
                    label,
                    padding,
                    &ctx,
                    field(chunk, "ciphertext"),
                    field(chunk, "iv"),
                )
                .unwrap_or_else(|e| panic!("{name} open: {e}"));
                assert_eq!(opened, plaintext, "{name} open plaintext");
                (aad, framed)
            } else {
                let aad = free_form_aad(kid, label, field(chunk, "aad"));
                let opened = open_free_form(
                    material.as_bytes(),
                    kid,
                    label,
                    field(chunk, "aad"),
                    field(chunk, "ciphertext"),
                    field(chunk, "iv"),
                )
                .unwrap_or_else(|e| panic!("{name} open: {e}"));
                assert_eq!(opened, plaintext, "{name} open plaintext");
                (aad, plaintext.as_bytes().to_vec())
            };
            assert_eq!(hex(&aad), field(chunk, "aad_hex"), "{name} aad");
            let body = seal_body(material.as_bytes(), kid, label, &aad, &nonce, &framed)
                .unwrap_or_else(|e| panic!("{name} seal: {e}"));
            assert_eq!(
                hex(&body[..body.len() - 32]),
                field(chunk, "base_ciphertext_hex"),
                "{name} base ct"
            );
            assert_eq!(
                hex(&body[body.len() - 32..]),
                field(chunk, "commitment_hex"),
                "{name} commitment"
            );
            let wire = make_sealed(kid, &nonce, &body);
            assert_eq!(wire.ciphertext, field(chunk, "ciphertext"), "{name} wire");
            assert_eq!(wire.iv, field(chunk, "iv"), "{name} iv");
        }
    }

    #[test]
    fn negatives_fail_closed() {
        let material = [b'2'; 48];
        let ctx = Kr2Context {
            schema_ver: 1,
            table: "subscribers",
            column: "email_enc",
            row_id: "row-1",
            subject_id: "owner-a",
            purpose: "rout-subscriber-aes",
        };
        let nonce = [7u8; 12];
        let sealed = seal_context_deterministic(
            &material,
            Kid::V2,
            "rout-subscriber-aes",
            Padding::Padme,
            &ctx,
            &nonce,
            "ann@example.org",
        )
        .unwrap();
        let open = |ct: &str, iv: &str| {
            open_context(
                &material,
                Kid::V2,
                "rout-subscriber-aes",
                Padding::Padme,
                &ctx,
                ct,
                iv,
            )
        };
        assert_eq!(
            open(&sealed.ciphertext, &sealed.iv).unwrap(),
            "ann@example.org"
        );
        // Tampered body byte, transplanted commitment, kid relabel,
        // suite downgrade, non-canonical base64, truncated body.
        let mut body = b64_decode(sealed.ciphertext.split(".s1.").nth(1).unwrap()).unwrap();
        body[0] ^= 1;
        assert!(open(&format!("kr2.v2.s1.{}", b64_encode(&body)), &sealed.iv).is_err());
        let mut body2 = b64_decode(sealed.ciphertext.split(".s1.").nth(1).unwrap()).unwrap();
        let last = body2.len() - 1;
        body2[last] ^= 1;
        assert!(open(&format!("kr2.v2.s1.{}", b64_encode(&body2)), &sealed.iv).is_err());
        assert!(open(&sealed.ciphertext.replace("kr2.v2.", "kr2.v1."), &sealed.iv).is_err());
        assert!(open(&sealed.ciphertext.replace(".s1.", "."), &sealed.iv).is_err());
        assert!(open(&format!("{}=", sealed.ciphertext), &sealed.iv).is_err());
        assert!(open("kr2.v2.s1.AAAA", &sealed.iv).is_err());
        // Wrong context field, wrong padding mode, wrong material,
        // purpose/label mismatch, short material.
        let other = Kr2Context {
            row_id: "row-2",
            ..ctx
        };
        assert!(open_context(
            &material,
            Kid::V2,
            "rout-subscriber-aes",
            Padding::Padme,
            &other,
            &sealed.ciphertext,
            &sealed.iv
        )
        .is_err());
        assert!(open_context(
            &material,
            Kid::V2,
            "rout-subscriber-aes",
            Padding::Fixed,
            &ctx,
            &sealed.ciphertext,
            &sealed.iv
        )
        .is_err());
        assert!(open_context(
            &[b'w'; 48],
            Kid::V2,
            "rout-subscriber-aes",
            Padding::Padme,
            &ctx,
            &sealed.ciphertext,
            &sealed.iv
        )
        .is_err());
        assert!(seal_context_deterministic(
            &material,
            Kid::V2,
            "other",
            Padding::Padme,
            &ctx,
            &nonce,
            "x"
        )
        .is_err());
        assert!(seal_free_form_deterministic(b"short", Kid::V2, "l", "a", &nonce, "x").is_err());
        // Cross-path: context seal never opens free-form and vice versa.
        assert!(open_free_form(
            &material,
            Kid::V2,
            "rout-subscriber-aes",
            "subscriber:owner-a:root",
            &sealed.ciphertext,
            &sealed.iv
        )
        .is_err());
        // Non-canonical frame (non-zero pad) validly sealed still refuses.
        let mut framed = frame_plaintext("ann@example.org", Padding::Padme).unwrap();
        let n = framed.len();
        framed[n - 1] = 1;
        let body = seal_body(
            &material,
            Kid::V2,
            "rout-subscriber-aes",
            &context_aad(Kid::V2, Padding::Padme, &ctx).unwrap(),
            &nonce,
            &framed,
        )
        .unwrap();
        let wire = make_sealed(Kid::V2, &nonce, &body);
        assert!(open(&wire.ciphertext, &wire.iv).is_err());
        // PADME/fixed bucket sizes.
        assert_eq!(padme_length(100), 104);
        assert_eq!(
            frame_plaintext(&"x".repeat(40), Padding::Padme)
                .unwrap()
                .len(),
            64
        );
        assert_eq!(
            frame_plaintext("ann@example.org", Padding::Fixed)
                .unwrap()
                .len(),
            256
        );
        assert!(frame_plaintext(&"x".repeat(70_000), Padding::Fixed).is_err());
        // Strict canonical unpad: validly-sealed off-bucket frames,
        // lying length prefixes and invalid UTF-8 all refuse, even
        // though AEAD + committing tag verify. (Moved here from the
        // TS test when TS-open became Rust-only.)
        let craft = |framed: &[u8], padding: Padding| {
            let body = seal_body(
                &material,
                Kid::V2,
                "rout-subscriber-aes",
                &context_aad(Kid::V2, padding, &ctx).unwrap(),
                &nonce,
                framed,
            )
            .unwrap();
            make_sealed(Kid::V2, &nonce, &body)
        };
        let frame = |body: &[u8], total: usize, prefix: u32| {
            let mut framed = vec![0u8; total];
            framed[..4].copy_from_slice(&prefix.to_be_bytes());
            framed[4..4 + body.len()].copy_from_slice(body);
            framed
        };
        let body = b"ann@example.org";
        // Positive controls first: canonical frames open.
        let good = craft(&frame(body, 64, 15), Padding::Padme);
        assert_eq!(open(&good.ciphertext, &good.iv).unwrap(), "ann@example.org");
        for total in [128usize, 65, 32] {
            let bad = craft(&frame(body, total, 15), Padding::Padme);
            assert!(
                open(&bad.ciphertext, &bad.iv).is_err(),
                "padme total {total}"
            );
        }
        for total in [64usize, 512, 255] {
            let bad = craft(&frame(body, total, 15), Padding::Fixed);
            assert!(
                open_context(
                    &material,
                    Kid::V2,
                    "rout-subscriber-aes",
                    Padding::Fixed,
                    &ctx,
                    &bad.ciphertext,
                    &bad.iv
                )
                .is_err(),
                "fixed total {total}"
            );
        }
        // Lying length prefix (beyond frame / shorter than body so
        // the tail is non-zero pad) and invalid UTF-8 body.
        let lying = craft(&frame(body, 64, 1000), Padding::Padme);
        assert!(open(&lying.ciphertext, &lying.iv).is_err());
        let short = craft(&frame(body, 64, 3), Padding::Padme);
        assert!(open(&short.ciphertext, &short.iv).is_err());
        let utf8 = craft(&frame(&[0xff, 0xfe], 64, 2), Padding::Padme);
        assert!(open(&utf8.ciphertext, &utf8.iv).is_err());
        // Production seal draws a fresh CSPRNG nonce: same tuple
        // seals differently twice and both open.
        let s1 = seal_context(
            &material,
            Kid::V2,
            "rout-subscriber-aes",
            Padding::Padme,
            &ctx,
            "ann@example.org",
        )
        .unwrap();
        let s2 = seal_context(
            &material,
            Kid::V2,
            "rout-subscriber-aes",
            Padding::Padme,
            &ctx,
            "ann@example.org",
        )
        .unwrap();
        assert_ne!(s1.iv, s2.iv);
        assert_ne!(s1.ciphertext, s2.ciphertext);
        assert_eq!(open(&s1.ciphertext, &s1.iv).unwrap(), "ann@example.org");
        assert_eq!(open(&s2.ciphertext, &s2.iv).unwrap(), "ann@example.org");
    }

    #[test]
    fn blind_index_matches_ts_pepper_vectors() {
        // Independently computed HMAC-SHA256(key="{label}-{kid}:{material}").
        assert_eq!(
            blind_index_hex(
                &[b'2'; 48],
                Kid::V2,
                "rout-subscriber-hash",
                "alice@example.test"
            )
            .unwrap(),
            "6cca00d18f96abfb8721bbf3a8988070022eaf0b09cadb37c89c43a2c19cca9f"
        );
        assert_eq!(
            blind_index_hex(
                &[b'1'; 48],
                Kid::V1,
                "rout-subscriber-hash",
                "alice@example.test"
            )
            .unwrap(),
            "a97c839f1b2d59a170a6616b6db0298aba5977c99557182356ef0811518083a7"
        );
        assert!(blind_index_hex(&[0xff; 48], Kid::V1, "rout-subscriber-hash", "x").is_err());
        assert!(blind_index_hex(&[b'1'; 48], Kid::V1, "rout-subscriber-hash", "").is_err());
    }
}

/// Fuzzing-only unframe entry (absent from normal builds).
#[cfg(fuzzing)]
pub fn fuzz_unframe(framed: &[u8], padding: Padding) -> Result<String, &'static str> {
    unframe_plaintext(framed, padding)
}

#[cfg(kani)]
mod kani_harnesses;
