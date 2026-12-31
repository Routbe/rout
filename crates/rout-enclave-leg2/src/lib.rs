//! ROUT owner device-enclave Leg2 verifier (ROUT / Delplanche, MPL-2.0).
//!
//! The private key never enters this code: signing happens inside the
//! owner's device enclave (WebAuthn platform authenticator / TPM 2.0 AK).
//! This crate only *verifies* wire-format evidence, fail-closed:
//! - WebAuthn assertion (ES256): rpIdHash, UP/UV flags, signCount clone
//!   detection, clientDataJSON type/challenge/origin, DER signature over
//!   `authenticatorData || SHA-256(clientDataJSON)`.
//! - TPM2 Quote attestation: magic, attestation type, extraData challenge
//!   binding, PCR selection + digest recomputation, ECDSA AK signature.
//! - COSE_Key (ES256) parsing for credential pinning at registration.
//! - Domain-separated, expiring challenges for Leg2 signing ceremonies.
//!
//! Honest limits: attestation *certificate chain* validation (packed/tpm
//! x5c to a vendor root) is NOT done here, therefore `hardware_claim`
//! stays false unless the caller supplies a separately verified chain.
//! RSA AK signatures are rejected as unsupported; use an ECC AK.
#![deny(unsafe_code)]

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const DOMAIN: &[u8] = b"ROUT-ENCLAVE-LEG2-v1";
pub const MAX_CHALLENGE_TTL_SECS: u64 = 600;
pub const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
pub const TPM_ALG_SHA256: u16 = 0x000b;
pub const TPM_ALG_ECDSA: u16 = 0x0019;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    Malformed(&'static str),
    RpIdMismatch,
    UserPresenceMissing,
    UserVerificationMissing,
    SignCountRollback { prev: u32, got: u32 },
    ChallengeMismatch,
    OriginNotAllowed,
    WrongClientDataType,
    CrossOrigin,
    CredentialNotPinned,
    SignatureInvalid,
    ChallengeExpired,
    ChallengeTtlTooLong,
    TpmMagicMismatch,
    TpmTypeMismatch,
    TpmExtraDataMismatch,
    TpmPcrDigestMismatch,
    TpmRequiredPcrMissing(u8),
    TpmClockUnsafe,
    Unsupported(&'static str),
}

impl core::fmt::Display for Reject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "REJECTED: {:?}", self)
    }
}
impl std::error::Error for Reject {}
pub type Verdict<T> = Result<T, Reject>;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Domain-separated Leg2 challenge. Binds purpose, the digest being
/// authorised, a fresh nonce and an expiry; replay across purposes or
/// digests yields a different challenge by construction.
pub fn derive_challenge(
    purpose: &str,
    digest: &[u8; 32],
    nonce: &[u8; 32],
    expiry_unix: u64,
) -> [u8; 32] {
    sha256_parts(&[
        DOMAIN,
        &(purpose.len() as u32).to_be_bytes(),
        purpose.as_bytes(),
        digest,
        nonce,
        &expiry_unix.to_be_bytes(),
    ])
}

pub fn check_challenge_window(now_unix: u64, issued_unix: u64, expiry_unix: u64) -> Verdict<()> {
    if expiry_unix <= issued_unix || expiry_unix - issued_unix > MAX_CHALLENGE_TTL_SECS {
        return Err(Reject::ChallengeTtlTooLong);
    }
    if now_unix > expiry_unix || now_unix < issued_unix {
        return Err(Reject::ChallengeExpired);
    }
    Ok(())
}

/// Clone detection: a non-zero counter must strictly increase. Both-zero
/// is the documented platform-authenticator case and is accepted once
/// per challenge (challenge freshness is enforced separately).
pub fn accept_sign_count(prev: u32, got: u32) -> Verdict<()> {
    if prev == 0 && got == 0 {
        return Ok(());
    }
    if got > prev {
        Ok(())
    } else {
        Err(Reject::SignCountRollback { prev, got })
    }
}

/// hardware_claim is fail-closed: it requires user verification, a real
/// attestation format, a non-zero AAGUID *and* a certificate chain the
/// caller verified out-of-band. fmt=none can never claim hardware.
pub fn hardware_claim_allowed(
    fmt: &str,
    user_verified: bool,
    aaguid: &[u8; 16],
    attestation_chain_verified: bool,
) -> bool {
    user_verified
        && attestation_chain_verified
        && aaguid.iter().any(|b| *b != 0)
        && matches!(fmt, "packed" | "tpm" | "android-key" | "apple")
}

// ---------- base64url / hex (bounded, no panics) ----------

pub fn b64url_decode(s: &str) -> Verdict<Vec<u8>> {
    if s.len() > 1_000_000 {
        return Err(Reject::Malformed("b64url too large"));
    }
    let mut vals = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return Err(Reject::Malformed("b64url alphabet")),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4 + 3);
    for chunk in vals.chunks(4) {
        if chunk.len() == 1 {
            return Err(Reject::Malformed("b64url length"));
        }
        let mut acc: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            acc |= (*v as u32) << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

pub fn b64url_encode(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            acc |= (*b as u32) << (16 - 8 * i);
        }
        out.push(A[(acc >> 18) as usize & 63] as char);
        out.push(A[(acc >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(A[(acc >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(A[acc as usize & 63] as char);
        }
    }
    out
}

pub fn hex_decode(s: &str) -> Verdict<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) || s.len() > 2_000_000 {
        return Err(Reject::Malformed("hex length"));
    }
    let nib = |c: u8| -> Verdict<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(Reject::Malformed("hex alphabet")),
        }
    };
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        out.push((nib(b[i])? << 4) | nib(b[i + 1])?);
    }
    Ok(out)
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------- WebAuthn assertion ----------

pub struct WebAuthnPolicy {
    pub rp_id: String,
    pub allowed_origins: Vec<String>,
    pub expected_challenge: [u8; 32],
    pub require_user_verification: bool,
    pub prev_sign_count: u32,
    pub pinned_credential_id: Vec<u8>,
    /// Uncompressed SEC1 point (65 bytes) of the pinned ES256 key.
    pub public_key_sec1: Vec<u8>,
}

pub struct WebAuthnAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnVerified {
    pub sign_count: u32,
    pub user_verified: bool,
    pub credential_id_sha256: [u8; 32],
}

pub fn verify_webauthn_assertion(
    a: &WebAuthnAssertion,
    p: &WebAuthnPolicy,
) -> Verdict<WebAuthnVerified> {
    if a.credential_id != p.pinned_credential_id {
        return Err(Reject::CredentialNotPinned);
    }
    // clientDataJSON
    let cd: serde_json::Value = serde_json::from_slice(&a.client_data_json)
        .map_err(|_| Reject::Malformed("clientDataJSON"))?;
    if cd.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err(Reject::WrongClientDataType);
    }
    if cd.get("crossOrigin").and_then(|v| v.as_bool()) == Some(true) {
        return Err(Reject::CrossOrigin);
    }
    let origin = cd
        .get("origin")
        .and_then(|v| v.as_str())
        .ok_or(Reject::Malformed("origin missing"))?;
    if !p.allowed_origins.iter().any(|o| o == origin) {
        return Err(Reject::OriginNotAllowed);
    }
    let challenge_b64 = cd
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or(Reject::Malformed("challenge missing"))?;
    if b64url_decode(challenge_b64)? != p.expected_challenge {
        return Err(Reject::ChallengeMismatch);
    }
    // authenticatorData: rpIdHash(32) || flags(1) || signCount(4) [|| ...]
    let ad = &a.authenticator_data;
    if ad.len() < 37 || ad.len() > 4096 {
        return Err(Reject::Malformed("authenticatorData length"));
    }
    if ad[0..32] != sha256(p.rp_id.as_bytes()) {
        return Err(Reject::RpIdMismatch);
    }
    let flags = ad[32];
    if flags & 0x01 == 0 {
        return Err(Reject::UserPresenceMissing);
    }
    let user_verified = flags & 0x04 != 0;
    if p.require_user_verification && !user_verified {
        return Err(Reject::UserVerificationMissing);
    }
    if flags & 0x40 != 0 {
        // AT (attested credential data) belongs to registration, not get.
        return Err(Reject::Malformed("AT flag in assertion"));
    }
    if flags & 0x80 != 0 {
        // ED extensions are refused fail-closed until a parser is audited.
        return Err(Reject::Unsupported("authenticator extensions (ED)"));
    }
    if ad.len() != 37 {
        return Err(Reject::Malformed("trailing authenticatorData"));
    }
    let sign_count = u32::from_be_bytes([ad[33], ad[34], ad[35], ad[36]]);
    accept_sign_count(p.prev_sign_count, sign_count)?;
    // ES256 signature over authenticatorData || SHA-256(clientDataJSON)
    let vk = VerifyingKey::from_sec1_bytes(&p.public_key_sec1)
        .map_err(|_| Reject::Malformed("pinned public key"))?;
    let sig = p256::ecdsa::DerSignature::from_bytes(&a.signature_der)
        .map_err(|_| Reject::Malformed("DER signature"))?;
    let signed = [ad.as_slice(), &sha256(&a.client_data_json)].concat();
    vk.verify(&signed, &sig)
        .map_err(|_| Reject::SignatureInvalid)?;
    Ok(WebAuthnVerified {
        sign_count,
        user_verified,
        credential_id_sha256: sha256(&a.credential_id),
    })
}

// ---------- COSE_Key (ES256) minimal CBOR ----------

struct Cbor<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Cbor<'a> {
    fn byte(&mut self) -> Verdict<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or(Reject::Malformed("cbor eof"))?;
        self.pos += 1;
        Ok(b)
    }
    fn arg(&mut self, ai: u8) -> Verdict<u64> {
        Ok(match ai {
            0..=23 => ai as u64,
            24 => self.byte()? as u64,
            25 => u16::from_be_bytes([self.byte()?, self.byte()?]) as u64,
            26 => {
                u32::from_be_bytes([self.byte()?, self.byte()?, self.byte()?, self.byte()?]) as u64
            }
            27 => {
                let mut b = [0u8; 8];
                for x in &mut b {
                    *x = self.byte()?;
                }
                u64::from_be_bytes(b)
            }
            _ => return Err(Reject::Malformed("cbor indefinite/reserved")),
        })
    }
    fn int(&mut self) -> Verdict<i64> {
        let ib = self.byte()?;
        let (major, ai) = (ib >> 5, ib & 0x1f);
        let v = self.arg(ai)?;
        match major {
            0 => i64::try_from(v).map_err(|_| Reject::Malformed("cbor int range")),
            1 => Ok(-1 - i64::try_from(v).map_err(|_| Reject::Malformed("cbor int range"))?),
            _ => Err(Reject::Malformed("cbor expected int")),
        }
    }
    fn bytes(&mut self) -> Verdict<Vec<u8>> {
        let ib = self.byte()?;
        if ib >> 5 != 2 {
            return Err(Reject::Malformed("cbor expected bstr"));
        }
        let len = usize::try_from(self.arg(ib & 0x1f)?)
            .map_err(|_| Reject::Malformed("cbor bstr len"))?;
        if len > 1024 || self.pos + len > self.buf.len() {
            return Err(Reject::Malformed("cbor bstr bounds"));
        }
        let out = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(out)
    }
    fn skip(&mut self, depth: u8) -> Verdict<()> {
        if depth > 8 {
            return Err(Reject::Malformed("cbor depth"));
        }
        let ib = self.byte()?;
        let (major, ai) = (ib >> 5, ib & 0x1f);
        match major {
            0 | 1 => {
                self.arg(ai)?;
            }
            2 | 3 => {
                let len = usize::try_from(self.arg(ai)?)
                    .map_err(|_| Reject::Malformed("cbor skip len"))?;
                // checked: a fuzz-found u64::MAX length overflowed pos+len.
                if len > self.buf.len().saturating_sub(self.pos) {
                    return Err(Reject::Malformed("cbor skip bounds"));
                }
                self.pos += len;
            }
            4 => {
                let n = self.arg(ai)?;
                if n > (self.buf.len() - self.pos) as u64 {
                    return Err(Reject::Malformed("cbor array bounds"));
                }
                for _ in 0..n {
                    self.skip(depth + 1)?;
                }
            }
            5 => {
                let n = self.arg(ai)?;
                if n > (self.buf.len() - self.pos) as u64 {
                    return Err(Reject::Malformed("cbor map bounds"));
                }
                for _ in 0..n {
                    self.skip(depth + 1)?;
                    self.skip(depth + 1)?;
                }
            }
            7 => {
                self.arg(ai)?;
            }
            _ => return Err(Reject::Malformed("cbor major")),
        }
        Ok(())
    }
}

/// Parse a COSE_Key for ES256 (kty=2 EC2, alg=-7, crv=1 P-256) and return
/// the uncompressed SEC1 point. Anything else is refused.
pub fn cose_es256_to_sec1(cose: &[u8]) -> Verdict<Vec<u8>> {
    if cose.len() > 4096 {
        return Err(Reject::Malformed("cose too large"));
    }
    let mut c = Cbor { buf: cose, pos: 0 };
    let ib = c.byte()?;
    if ib >> 5 != 5 {
        return Err(Reject::Malformed("cose not a map"));
    }
    let entries = c.arg(ib & 0x1f)?;
    if entries > 16 {
        return Err(Reject::Malformed("cose entries"));
    }
    let (mut kty, mut alg, mut crv) = (None, None, None);
    let (mut x, mut y) = (None, None);
    for _ in 0..entries {
        match c.int()? {
            1 => kty = Some(c.int()?),
            3 => alg = Some(c.int()?),
            -1 => crv = Some(c.int()?),
            -2 => x = Some(c.bytes()?),
            -3 => y = Some(c.bytes()?),
            _ => c.skip(0)?,
        }
    }
    if c.pos != cose.len() {
        return Err(Reject::Malformed("cose trailing bytes"));
    }
    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err(Reject::Unsupported("COSE key is not ES256/P-256"));
    }
    let (x, y) = (
        x.ok_or(Reject::Malformed("cose x"))?,
        y.ok_or(Reject::Malformed("cose y"))?,
    );
    if x.len() != 32 || y.len() != 32 {
        return Err(Reject::Malformed("cose coordinate length"));
    }
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|_| Reject::Malformed("cose point not on curve"))?;
    Ok(sec1)
}

// ---------- TPM2 Quote ----------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Verdict<&'a [u8]> {
        if n > self.buf.len().saturating_sub(self.pos) {
            return Err(Reject::Malformed("tpm truncated"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Verdict<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Verdict<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Verdict<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Verdict<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }
    fn tpm2b(&mut self) -> Verdict<Vec<u8>> {
        let len = self.u16()? as usize;
        if len > 4096 {
            return Err(Reject::Malformed("tpm2b too large"));
        }
        Ok(self.take(len)?.to_vec())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmQuote {
    pub extra_data: Vec<u8>,
    pub clock_safe: bool,
    pub firmware_version: u64,
    /// (hash_alg, selected PCR indices ascending)
    pub pcr_selection: Vec<(u16, Vec<u8>)>,
    pub pcr_digest: Vec<u8>,
}

pub fn parse_tpm_quote(attest: &[u8]) -> Verdict<TpmQuote> {
    if attest.len() > 8192 {
        return Err(Reject::Malformed("attest too large"));
    }
    let mut r = Reader {
        buf: attest,
        pos: 0,
    };
    if r.u32()? != TPM_GENERATED_VALUE {
        return Err(Reject::TpmMagicMismatch);
    }
    if r.u16()? != TPM_ST_ATTEST_QUOTE {
        return Err(Reject::TpmTypeMismatch);
    }
    let _qualified_signer = r.tpm2b()?;
    let extra_data = r.tpm2b()?;
    let _clock = r.u64()?;
    let _reset_count = r.u32()?;
    let _restart_count = r.u32()?;
    let clock_safe = r.u8()? != 0;
    let firmware_version = r.u64()?;
    let count = r.u32()?;
    if count == 0 || count > 8 {
        return Err(Reject::Malformed("pcr selection count"));
    }
    let mut pcr_selection = Vec::new();
    for _ in 0..count {
        let hash = r.u16()?;
        let size = r.u8()? as usize;
        if size == 0 || size > 4 {
            return Err(Reject::Malformed("pcr select size"));
        }
        let bitmap = r.take(size)?.to_vec();
        let mut pcrs = Vec::new();
        for (byte_idx, byte) in bitmap.iter().enumerate() {
            for bit in 0..8 {
                if byte & (1 << bit) != 0 {
                    pcrs.push((byte_idx * 8 + bit) as u8);
                }
            }
        }
        pcr_selection.push((hash, pcrs));
    }
    let pcr_digest = r.tpm2b()?;
    if r.pos != attest.len() {
        return Err(Reject::Malformed("attest trailing bytes"));
    }
    Ok(TpmQuote {
        extra_data,
        clock_safe,
        firmware_version,
        pcr_selection,
        pcr_digest,
    })
}

/// Parse a TPMT_SIGNATURE with TPM_ALG_ECDSA/SHA-256 into raw r||s.
pub fn parse_tpm_ecdsa_signature(sig: &[u8]) -> Verdict<[u8; 64]> {
    let mut r = Reader { buf: sig, pos: 0 };
    if r.u16()? != TPM_ALG_ECDSA {
        return Err(Reject::Unsupported(
            "AK signature is not ECDSA (use ECC AK)",
        ));
    }
    if r.u16()? != TPM_ALG_SHA256 {
        return Err(Reject::Unsupported("AK signature hash is not SHA-256"));
    }
    let rb = r.tpm2b()?;
    let sb = r.tpm2b()?;
    if r.pos != sig.len() || rb.len() > 32 || sb.len() > 32 || rb.is_empty() || sb.is_empty() {
        return Err(Reject::Malformed("ecdsa r/s length"));
    }
    let mut out = [0u8; 64];
    out[32 - rb.len()..32].copy_from_slice(&rb);
    out[64 - sb.len()..].copy_from_slice(&sb);
    Ok(out)
}

pub struct TpmPolicy {
    pub expected_challenge: [u8; 32],
    pub required_pcrs_sha256: Vec<u8>,
    /// PCR values (32 bytes each) for the SHA-256 bank, keyed by index,
    /// in ascending index order of the quote selection.
    pub pcr_values_sha256: Vec<(u8, [u8; 32])>,
    pub ak_public_key_sec1: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmVerified {
    pub pcrs: Vec<u8>,
    pub firmware_version: u64,
}

pub fn verify_tpm_quote(attest: &[u8], signature: &[u8], p: &TpmPolicy) -> Verdict<TpmVerified> {
    let q = parse_tpm_quote(attest)?;
    if !q.clock_safe {
        return Err(Reject::TpmClockUnsafe);
    }
    if q.extra_data != p.expected_challenge {
        return Err(Reject::TpmExtraDataMismatch);
    }
    let (_, selected) = q
        .pcr_selection
        .iter()
        .find(|(hash, _)| *hash == TPM_ALG_SHA256)
        .ok_or(Reject::Unsupported("no SHA-256 PCR bank in quote"))?;
    for req in &p.required_pcrs_sha256 {
        if !selected.contains(req) {
            return Err(Reject::TpmRequiredPcrMissing(*req));
        }
    }
    // Recompute pcrDigest = SHA-256(PCR values in selection order).
    let mut concat = Vec::with_capacity(selected.len() * 32);
    for idx in selected {
        let (_, v) = p
            .pcr_values_sha256
            .iter()
            .find(|(i, _)| i == idx)
            .ok_or(Reject::Malformed("missing PCR value for selected PCR"))?;
        concat.extend_from_slice(v);
    }
    if q.pcr_digest != sha256(&concat) {
        return Err(Reject::TpmPcrDigestMismatch);
    }
    let raw = parse_tpm_ecdsa_signature(signature)?;
    let vk = VerifyingKey::from_sec1_bytes(&p.ak_public_key_sec1)
        .map_err(|_| Reject::Malformed("AK public key"))?;
    let sig =
        Signature::from_bytes(&raw.into()).map_err(|_| Reject::Malformed("ecdsa signature"))?;
    vk.verify(attest, &sig)
        .map_err(|_| Reject::SignatureInvalid)?;
    Ok(TpmVerified {
        pcrs: selected.clone(),
        firmware_version: q.firmware_version,
    })
}

/// Fuzz/property entry point: arbitrary bytes must never panic any parser.
pub fn parse_anything_no_panic(data: &[u8]) {
    let _ = parse_tpm_quote(data);
    let _ = parse_tpm_ecdsa_signature(data);
    let _ = cose_es256_to_sec1(data);
    let _ = b64url_decode(core::str::from_utf8(data).unwrap_or(""));
    let _ = hex_decode(core::str::from_utf8(data).unwrap_or(""));
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn sign_count_never_accepts_rollback() {
        let prev: u32 = kani::any();
        let got: u32 = kani::any();
        if accept_sign_count(prev, got).is_ok() {
            assert!((prev == 0 && got == 0) || got > prev);
        }
    }

    #[kani::proof]
    fn challenge_window_never_accepts_expired_or_long_ttl() {
        let now: u64 = kani::any();
        let issued: u64 = kani::any();
        let expiry: u64 = kani::any();
        kani::assume(issued <= 4_000_000_000 && expiry <= 4_000_000_000);
        if check_challenge_window(now, issued, expiry).is_ok() {
            assert!(now <= expiry && expiry - issued <= MAX_CHALLENGE_TTL_SECS);
        }
    }

    #[kani::proof]
    fn hardware_claim_requires_verified_chain() {
        let uv: bool = kani::any();
        let chain: bool = kani::any();
        let aaguid = [1u8; 16];
        if hardware_claim_allowed("none", uv, &aaguid, chain) {
            assert!(false, "fmt=none must never claim hardware");
        }
        if hardware_claim_allowed("packed", uv, &aaguid, chain) {
            assert!(uv && chain);
        }
    }
}

/// WASM surface (wasm32 cdylib): pure policy functions only, no pointers,
/// no private-key material can cross this boundary by construction.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)] // only for #[unsafe(no_mangle)] export names; bodies are safe
pub mod wasm_exports {
    #[unsafe(no_mangle)]
    pub extern "C" fn rout_enclave_leg2_abi_version() -> u32 {
        1
    }
    /// 1 = accept, 0 = rollback/clone reject.
    #[unsafe(no_mangle)]
    pub extern "C" fn rout_enclave_accept_sign_count(prev: u32, got: u32) -> u32 {
        u32::from(super::accept_sign_count(prev, got).is_ok())
    }
    /// 1 = inside window, 0 = expired / TTL too long.
    #[unsafe(no_mangle)]
    pub extern "C" fn rout_enclave_challenge_window_ok(now: u64, issued: u64, expiry: u64) -> u32 {
        u32::from(super::check_challenge_window(now, issued, expiry).is_ok())
    }
}
