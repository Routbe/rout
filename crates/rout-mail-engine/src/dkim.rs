//! SRS, ARC and dual DKIM (RSA-2048 + Ed25519) for ROUT MAIL.
//!
//! DKIM is RFC 6376 relaxed/relaxed only — the one canonicalisation
//! pair that survives real-world header refolding, and the only one
//! this engine will sign or accept. Signing is real cryptography via
//! RustCrypto: `rsa` PKCS#1 v1.5 with SHA-256 for `rsa-sha256`
//! (keys below 2048 bits are refused) and `ed25519-dalek` for
//! `ed25519-sha256` (RFC 8463). Both signatures are produced for
//! every message (dual-signing) so a verifier that understands
//! either algorithm can validate, and RSA can be retired without a
//! flag day.
//!
//! Protected headers: the signed set always includes every present
//! header from [`PROTECTED_HEADERS`] (the RFC 9788-style protected
//! header policy: From/To/Cc/Subject/Date/Message-ID/Reply-To/
//! MIME-Version/Content-Type), From must be present exactly once,
//! and verification fails if a protected header is present but was
//! not signed, or if From is duplicated — the two shapes that let a
//! relay add a second, unsigned identity header downstream.
//!
//! Honest limits: DNS key retrieval, DMARC/SPF evaluation and
//! ARC cv= chain-of-custody *policy* live outside this crate (they
//! need a resolver and a clock policy). What is here is the
//! byte-exact canonicalisation, signing, verification, SRS token
//! mint/open with TTL, and ARC seal/verify chain mechanics, all
//! testable offline with generated keys.

use crate::mime::Message;
use crate::util::{
    b64_decode, b64_encode, crockford_decode, crockford_encode, ct_eq, hmac_parts, sha256,
};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::signature::{SignatureEncoding, Signer as RsaSigner, Verifier as RsaVerifier};
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};

pub const PROTECTED_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "reply-to",
    "mime-version",
    "content-type",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimError {
    MissingFrom,
    DuplicateFrom,
    ProtectedHeaderUnsigned,
    BodyHashMismatch,
    SignatureInvalid,
    MalformedSignatureHeader,
    KeyTooSmall,
    UnsupportedAlgorithm,
}

// ---------------------------------------------------------------------
// Canonicalisation (RFC 6376 §3.4.2 relaxed header, §3.4.4 relaxed body)
// ---------------------------------------------------------------------

#[must_use]
pub fn canon_header_relaxed(name: &str, value: &[u8]) -> Vec<u8> {
    // Unfold, compress WSP runs to one SP, trim WSP at both ends.
    let mut v: Vec<u8> = Vec::with_capacity(value.len());
    let mut i = 0;
    let mut pending_space = false;
    while i < value.len() {
        let c = value[i];
        if c == b'\r' && value.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if c == b' ' || c == b'\t' {
            pending_space = true;
            i += 1;
            continue;
        }
        if pending_space && !v.is_empty() {
            v.push(b' ');
        }
        pending_space = false;
        v.push(c);
        i += 1;
    }
    let mut out = name.to_ascii_lowercase().into_bytes();
    out.push(b':');
    out.extend_from_slice(&v);
    out.extend_from_slice(b"\r\n");
    out
}

#[must_use]
pub fn canon_body_relaxed(body: &[u8]) -> Vec<u8> {
    // Split into lines on CRLF (a lone LF is body content, kept).
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + 1 < body.len() {
        if body[i] == b'\r' && body[i + 1] == b'\n' {
            lines.push(canon_body_line(&body[start..i]));
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < body.len() {
        lines.push(canon_body_line(&body[start..]));
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let mut out = Vec::new();
    for line in &lines {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    if out.is_empty() {
        // RFC 6376 §3.4.4: no body still canonicalises to one CRLF.
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn canon_body_line(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len());
    let mut pending_space = false;
    for &c in line {
        if c == b' ' || c == b'\t' {
            pending_space = true;
        } else {
            if pending_space && !out.is_empty() {
                out.push(b' ');
            }
            pending_space = false;
            out.push(c);
        }
    }
    out
}

/// `bh=` body hash, byte-exact over the relaxed canonical body.
#[must_use]
pub fn body_hash_b64(body: &[u8]) -> String {
    b64_encode(&sha256(&canon_body_relaxed(body)))
}

fn signed_header_names(msg: &Message) -> Result<Vec<String>, DkimError> {
    let from_count = msg.get_all("from").len();
    if from_count == 0 {
        return Err(DkimError::MissingFrom);
    }
    if from_count > 1 {
        return Err(DkimError::DuplicateFrom);
    }
    Ok(PROTECTED_HEADERS
        .iter()
        .filter(|name| !msg.get_all(name).is_empty())
        .map(|s| s.to_string())
        .collect())
}

/// Canonical signed-headers block: for each name in h= order, the
/// bottom-most not-yet-used occurrence (RFC 6376 §5.4), then the
/// DKIM-Signature header itself with empty b= and no trailing CRLF.
fn signing_input(msg: &Message, h_list: &[String], sig_header_value: &str) -> Vec<u8> {
    let mut used = vec![false; msg.headers.len()];
    let mut out = Vec::new();
    for name in h_list {
        // Bottom-up search for an unused occurrence.
        for idx in (0..msg.headers.len()).rev() {
            if !used[idx] && msg.headers[idx].name_lc() == *name {
                used[idx] = true;
                out.extend_from_slice(&canon_header_relaxed(
                    &msg.headers[idx].name,
                    &msg.headers[idx].value,
                ));
                break;
            }
        }
    }
    let sig = canon_header_relaxed("DKIM-Signature", sig_header_value.as_bytes());
    out.extend_from_slice(&sig[..sig.len() - 2]); // strip final CRLF
    out
}

fn sig_header_value(
    algorithm: &str,
    domain: &str,
    selector: &str,
    h_list: &[String],
    bh: &str,
    signature_b64: &str,
) -> String {
    format!(
        "v=1; a={algorithm}; c=relaxed/relaxed; d={domain}; s={selector}; h={}; bh={bh}; b={signature_b64}",
        h_list.join(":")
    )
}

/// Sign with RSA (refuses <2048-bit keys) and Ed25519; returns the
/// two DKIM-Signature header values (without the field name).
pub fn dual_sign(
    msg: &Message,
    domain: &str,
    selector: &str,
    rsa_key: &RsaPrivateKey,
    ed_key: &SigningKey,
) -> Result<(String, String), DkimError> {
    use rsa::traits::PublicKeyParts;
    if rsa_key.n().bit_width() < 2048 {
        return Err(DkimError::KeyTooSmall);
    }
    let h_list = signed_header_names(msg)?;
    let bh = body_hash_b64(&msg.body);

    let rsa_value_empty = sig_header_value("rsa-sha256", domain, selector, &h_list, &bh, "");
    let input = signing_input(msg, &h_list, &rsa_value_empty);
    let rsa_signing = RsaSigningKey::<sha2_11::Sha256>::new(rsa_key.clone());
    let rsa_sig: RsaSignature = rsa_signing.sign(&input);
    let rsa_value = sig_header_value(
        "rsa-sha256",
        domain,
        selector,
        &h_list,
        &bh,
        &b64_encode(&rsa_sig.to_bytes()),
    );

    let ed_value_empty = sig_header_value("ed25519-sha256", domain, selector, &h_list, &bh, "");
    let input = signing_input(msg, &h_list, &ed_value_empty);
    // RFC 8463: sign the SHA-256 hash of the canonicalised data.
    let ed_sig = ed_key.sign(&sha256(&input));
    let ed_value = sig_header_value(
        "ed25519-sha256",
        domain,
        selector,
        &h_list,
        &bh,
        &b64_encode(&ed_sig.to_bytes()),
    );
    Ok((rsa_value, ed_value))
}

struct ParsedSig {
    algorithm: String,
    domain: String,
    h_list: Vec<String>,
    bh: String,
    b: String,
    /// The header value with b= emptied, for signing-input rebuild.
    value_b_empty: String,
}

fn parse_sig_header(value: &str) -> Result<ParsedSig, DkimError> {
    let mut algorithm = None;
    let mut domain = None;
    let mut h_list = None;
    let mut bh = None;
    let mut b = None;
    let mut b_span = None;
    // Track byte offsets for the b= value so it can be emptied
    // byte-exactly (canonicalisation then handles the rest).
    let mut offset = 0usize;
    for part in value.split(';') {
        let part_start = offset;
        offset += part.len() + 1;
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "a" => algorithm = Some(v.to_string()),
            "d" => domain = Some(v.to_string()),
            "h" => {
                h_list = Some(
                    v.split(':')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect::<Vec<_>>(),
                )
            }
            "bh" => bh = Some(v.to_string()),
            "b" => {
                b = Some(v.to_string());
                let eq = part.find('=').unwrap_or(0);
                let val_start = part_start + eq + 1;
                b_span = Some((val_start, part_start + part.len()));
            }
            "c" if v != "relaxed/relaxed" => return Err(DkimError::UnsupportedAlgorithm),
            _ => {}
        }
    }
    let (algorithm, domain, h_list, bh, b, (bs, be)) =
        match (algorithm, domain, h_list, bh, b, b_span) {
            (Some(a), Some(d), Some(h), Some(bh), Some(b), Some(span)) => (a, d, h, bh, b, span),
            _ => return Err(DkimError::MalformedSignatureHeader),
        };
    let mut value_b_empty = value.to_string();
    value_b_empty.replace_range(bs..be, "");
    Ok(ParsedSig {
        algorithm,
        domain,
        h_list,
        bh,
        b,
        value_b_empty,
    })
}

fn check_protected(msg: &Message, parsed: &ParsedSig) -> Result<(), DkimError> {
    let from_count = msg.get_all("from").len();
    if from_count == 0 {
        return Err(DkimError::MissingFrom);
    }
    if from_count > 1 {
        return Err(DkimError::DuplicateFrom);
    }
    for name in PROTECTED_HEADERS {
        if !msg.get_all(name).is_empty() && !parsed.h_list.iter().any(|h| h == name) {
            return Err(DkimError::ProtectedHeaderUnsigned);
        }
    }
    Ok(())
}

/// Verify one DKIM-Signature header value against the message.
/// Exactly one of the two keys must match the a= algorithm.
pub fn verify(
    msg: &Message,
    sig_header_value: &str,
    rsa_key: Option<&RsaPublicKey>,
    ed_key: Option<&VerifyingKey>,
) -> Result<String, DkimError> {
    let parsed = parse_sig_header(sig_header_value)?;
    check_protected(msg, &parsed)?;
    if !ct_eq(body_hash_b64(&msg.body).as_bytes(), parsed.bh.as_bytes()) {
        return Err(DkimError::BodyHashMismatch);
    }
    let input = signing_input(msg, &parsed.h_list, &parsed.value_b_empty);
    let sig_bytes = b64_decode(&parsed.b).ok_or(DkimError::MalformedSignatureHeader)?;
    match parsed.algorithm.as_str() {
        "rsa-sha256" => {
            let key = rsa_key.ok_or(DkimError::UnsupportedAlgorithm)?;
            let verifying = RsaVerifyingKey::<sha2_11::Sha256>::new(key.clone());
            let sig = RsaSignature::try_from(sig_bytes.as_slice())
                .map_err(|_| DkimError::SignatureInvalid)?;
            verifying
                .verify(&input, &sig)
                .map_err(|_| DkimError::SignatureInvalid)?;
        }
        "ed25519-sha256" => {
            let key = ed_key.ok_or(DkimError::UnsupportedAlgorithm)?;
            let sig =
                EdSignature::from_slice(&sig_bytes).map_err(|_| DkimError::SignatureInvalid)?;
            key.verify(&sha256(&input), &sig)
                .map_err(|_| DkimError::SignatureInvalid)?;
        }
        _ => return Err(DkimError::UnsupportedAlgorithm),
    }
    Ok(parsed.domain)
}

// ---------------------------------------------------------------------
// SRS (Sender Rewriting Scheme) with HMAC + TTL
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrsError {
    BadAddress,
    BadToken,
    Expired,
}

/// Rewrite `local@domain` as `SRS0=<mac>=<expiry>=<domain>=<local>@<forwarder>`.
/// The MAC binds local, domain and expiry; TTL is explicit so a
/// harvested SRS address dies instead of becoming a permanent
/// open-relay token.
pub fn srs_mint(
    key: &[u8; 32],
    local: &str,
    domain: &str,
    forwarder_domain: &str,
    expires_at: u64,
) -> Result<String, SrsError> {
    if local.contains('=') || domain.contains('=') || local.is_empty() {
        return Err(SrsError::BadAddress);
    }
    let mac = hmac_parts(
        key,
        "srs0",
        &[
            local.as_bytes(),
            domain.as_bytes(),
            &expires_at.to_be_bytes(),
        ],
    );
    Ok(format!(
        "SRS0={}={}={}={}@{}",
        crockford_encode(&mac[..10]),
        crockford_encode(&expires_at.to_be_bytes()),
        domain,
        local,
        forwarder_domain
    ))
}

/// Verify and unwrap an SRS0 local-part. Returns `(local, domain)`.
pub fn srs_open(key: &[u8; 32], srs_local: &str, now: u64) -> Result<(String, String), SrsError> {
    let rest = srs_local.strip_prefix("SRS0=").ok_or(SrsError::BadToken)?;
    let parts: Vec<&str> = rest.splitn(4, '=').collect();
    if parts.len() != 4 {
        return Err(SrsError::BadToken);
    }
    let (mac_s, expiry_s, domain, local) = (parts[0], parts[1], parts[2], parts[3]);
    let expiry_bytes = crockford_decode(expiry_s).ok_or(SrsError::BadToken)?;
    if expiry_bytes.len() != 8 {
        return Err(SrsError::BadToken);
    }
    let expires_at = u64::from_be_bytes(expiry_bytes.try_into().map_err(|_| SrsError::BadToken)?);
    let mac = hmac_parts(
        key,
        "srs0",
        &[
            local.as_bytes(),
            domain.as_bytes(),
            &expires_at.to_be_bytes(),
        ],
    );
    if !ct_eq(crockford_encode(&mac[..10]).as_bytes(), mac_s.as_bytes()) {
        return Err(SrsError::BadToken);
    }
    if now >= expires_at {
        return Err(SrsError::Expired);
    }
    Ok((local.to_string(), domain.to_string()))
}

// ---------------------------------------------------------------------
// ARC (RFC 8617) seal chain mechanics
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcError {
    BadInstance,
    SignatureInvalid,
    BodyHashMismatch,
    Dkim(DkimError),
}

/// One ARC instance: the three header values (without field names).
#[derive(Debug, Clone)]
pub struct ArcInstance {
    pub instance: u32,
    pub auth_results: String,
    pub message_signature: String,
    pub seal: String,
}

/// Create the next ARC instance over `msg`. `cv` is the chain
/// validation result for the prior chain ("none" for i=1, else
/// "pass"/"fail" as evaluated by the caller). The seal signs the
/// AAR, AMS and its own b=-emptied value in order, plus the prior
/// seal when present, so removing or reordering an instance breaks
/// verification.
pub fn arc_seal(
    msg: &Message,
    domain: &str,
    selector: &str,
    auth_results: &str,
    prior: &[ArcInstance],
    cv: &str,
    ed_key: &SigningKey,
) -> Result<ArcInstance, ArcError> {
    let instance = prior.len() as u32 + 1;
    if instance == 1 && cv != "none" {
        return Err(ArcError::BadInstance);
    }
    if instance > 1 && cv == "none" {
        return Err(ArcError::BadInstance);
    }
    let h_list = signed_header_names(msg).map_err(ArcError::Dkim)?;
    let bh = body_hash_b64(&msg.body);
    let ams_empty = format!(
        "i={instance}; a=ed25519-sha256; c=relaxed/relaxed; d={domain}; s={selector}; h={}; bh={bh}; b=",
        h_list.join(":")
    );
    let ams_input = signing_input_named(msg, &h_list, "ARC-Message-Signature", &ams_empty);
    let ams_sig = ed_key.sign(&sha256(&ams_input));
    let ams = format!("{ams_empty}{}", b64_encode(&ams_sig.to_bytes()));

    let aar = format!("i={instance}; {auth_results}");
    let seal_empty = format!(
        "i={instance}; a=ed25519-sha256; c=relaxed/relaxed; d={domain}; s={selector}; cv={cv}; b="
    );
    // RFC 8617 §5.1.1: seal scope is every ARC set up to and
    // including this one, in increasing instance order, AAR/AMS/AS
    // within a set. (First version sealed only prior seals; that
    // was not RFC scope and is corrected here. cv=fail uses the
    // §5.1.2 reduced scope: only the newest set.)
    let mut seal_input = Vec::new();
    if cv != "fail" {
        for p in prior {
            seal_input.extend_from_slice(&canon_header_relaxed(
                "ARC-Authentication-Results",
                p.auth_results.as_bytes(),
            ));
            seal_input.extend_from_slice(&canon_header_relaxed(
                "ARC-Message-Signature",
                p.message_signature.as_bytes(),
            ));
            seal_input.extend_from_slice(&canon_header_relaxed("ARC-Seal", p.seal.as_bytes()));
        }
    }
    seal_input.extend_from_slice(&canon_header_relaxed(
        "ARC-Authentication-Results",
        aar.as_bytes(),
    ));
    seal_input.extend_from_slice(&canon_header_relaxed(
        "ARC-Message-Signature",
        ams.as_bytes(),
    ));
    let seal_canon = canon_header_relaxed("ARC-Seal", seal_empty.as_bytes());
    seal_input.extend_from_slice(&seal_canon[..seal_canon.len() - 2]);
    let seal_sig = ed_key.sign(&sha256(&seal_input));
    Ok(ArcInstance {
        instance,
        auth_results: aar,
        message_signature: ams,
        seal: format!("{seal_empty}{}", b64_encode(&seal_sig.to_bytes())),
    })
}

fn signing_input_named(
    msg: &Message,
    h_list: &[String],
    sig_name: &str,
    sig_value: &str,
) -> Vec<u8> {
    let mut used = vec![false; msg.headers.len()];
    let mut out = Vec::new();
    for name in h_list {
        for idx in (0..msg.headers.len()).rev() {
            if !used[idx] && msg.headers[idx].name_lc() == *name {
                used[idx] = true;
                out.extend_from_slice(&canon_header_relaxed(
                    &msg.headers[idx].name,
                    &msg.headers[idx].value,
                ));
                break;
            }
        }
    }
    let sig = canon_header_relaxed(sig_name, sig_value.as_bytes());
    out.extend_from_slice(&sig[..sig.len() - 2]);
    out
}

/// Verify a full ARC chain (instances in order, one key per
/// instance supplied by the caller from DNS). Checks instance
/// numbering, each AMS body hash + signature, and each seal over
/// the prior seals + its AAR/AMS.
pub fn arc_verify(
    msg: &Message,
    chain: &[ArcInstance],
    keys: &[VerifyingKey],
) -> Result<(), ArcError> {
    if chain.len() != keys.len() || chain.is_empty() {
        return Err(ArcError::BadInstance);
    }
    for (idx, inst) in chain.iter().enumerate() {
        if inst.instance != idx as u32 + 1 {
            return Err(ArcError::BadInstance);
        }
        // AMS: reuse DKIM parsing by treating it as a sig header.
        let parsed = parse_sig_header(&inst.message_signature).map_err(ArcError::Dkim)?;
        if !ct_eq(body_hash_b64(&msg.body).as_bytes(), parsed.bh.as_bytes()) {
            return Err(ArcError::BodyHashMismatch);
        }
        let input = signing_input_named(
            msg,
            &parsed.h_list,
            "ARC-Message-Signature",
            &parsed.value_b_empty,
        );
        let sig_bytes = b64_decode(&parsed.b).ok_or(ArcError::SignatureInvalid)?;
        let sig = EdSignature::from_slice(&sig_bytes).map_err(|_| ArcError::SignatureInvalid)?;
        keys[idx]
            .verify(&sha256(&input), &sig)
            .map_err(|_| ArcError::SignatureInvalid)?;

        // Seal.
        let seal_parsed = parse_seal(&inst.seal)?;
        let mut seal_input = Vec::new();
        for p in &chain[..idx] {
            seal_input.extend_from_slice(&canon_header_relaxed(
                "ARC-Authentication-Results",
                p.auth_results.as_bytes(),
            ));
            seal_input.extend_from_slice(&canon_header_relaxed(
                "ARC-Message-Signature",
                p.message_signature.as_bytes(),
            ));
            seal_input.extend_from_slice(&canon_header_relaxed("ARC-Seal", p.seal.as_bytes()));
        }
        seal_input.extend_from_slice(&canon_header_relaxed(
            "ARC-Authentication-Results",
            inst.auth_results.as_bytes(),
        ));
        seal_input.extend_from_slice(&canon_header_relaxed(
            "ARC-Message-Signature",
            inst.message_signature.as_bytes(),
        ));
        let seal_canon = canon_header_relaxed("ARC-Seal", seal_parsed.0.as_bytes());
        seal_input.extend_from_slice(&seal_canon[..seal_canon.len() - 2]);
        let seal_sig =
            EdSignature::from_slice(&seal_parsed.1).map_err(|_| ArcError::SignatureInvalid)?;
        keys[idx]
            .verify(&sha256(&seal_input), &seal_sig)
            .map_err(|_| ArcError::SignatureInvalid)?;
    }
    Ok(())
}

fn parse_seal(value: &str) -> Result<(String, Vec<u8>), ArcError> {
    // Returns (value with b= emptied, signature bytes).
    let mut offset = 0usize;
    for part in value.split(';') {
        let part_start = offset;
        offset += part.len() + 1;
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim() == "b" {
            let eq = part.find('=').unwrap_or(0);
            let mut empty = value.to_string();
            empty.replace_range(part_start + eq + 1..part_start + part.len(), "");
            let sig = b64_decode(v.trim()).ok_or(ArcError::SignatureInvalid)?;
            return Ok((empty, sig));
        }
    }
    Err(ArcError::SignatureInvalid)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn test_msg() -> Message {
        Message::parse(
            b"From: Alice <alice@sender.example>\r\nTo: alias@routmail.eu\r\nSubject:  Hello   world \r\nDate: Tue, 29 Dec 2026 01:00:00 +0100\r\nMessage-ID: <m1@sender.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello  world  \r\nsecond\tline\r\n\r\n\r\n",
        )
        .unwrap()
    }

    fn rsa_key() -> RsaPrivateKey {
        // Test-only key generation; production keys come from custody.
        RsaPrivateKey::new(&mut rsa::rand_core::UnwrapErr(getrandom::SysRng), 2048).unwrap()
    }

    #[test]
    fn bh_is_byte_exact_relaxed() {
        // Expected canonical body written out by hand: WSP runs
        // compressed, trailing WSP stripped, trailing empty lines
        // removed, single final CRLF.
        let expected: &[u8] = b"Hello world\r\nsecond line\r\n";
        let mut h = Sha256::new();
        h.update(expected);
        let expected_bh = b64_encode(&h.finalize());
        assert_eq!(body_hash_b64(&test_msg().body), expected_bh);
        assert_eq!(canon_body_relaxed(b""), b"\r\n");
        assert_eq!(
            canon_body_relaxed(b"no trailing crlf"),
            b"no trailing crlf\r\n"
        );
        // Header canon byte-exact.
        assert_eq!(
            canon_header_relaxed("Subject", b"  Hello   world \r\n\t folded "),
            b"subject:Hello world folded\r\n"
        );
    }

    #[test]
    fn dual_sign_verify_and_tamper() {
        let msg = test_msg();
        let rsa = rsa_key();
        let ed = SigningKey::from_bytes(&[7u8; 32]);
        let (rsa_sig, ed_sig) = dual_sign(&msg, "routmail.eu", "s1", &rsa, &ed).unwrap();
        assert_eq!(
            verify(&msg, &rsa_sig, Some(&rsa.to_public_key()), None).unwrap(),
            "routmail.eu"
        );
        assert_eq!(
            verify(&msg, &ed_sig, None, Some(&ed.verifying_key())).unwrap(),
            "routmail.eu"
        );
        // Body tamper breaks bh for both.
        let mut bad = msg.clone();
        bad.body = b"Hello world\r\nsecond line!\r\n".to_vec();
        assert_eq!(
            verify(&bad, &rsa_sig, Some(&rsa.to_public_key()), None),
            Err(DkimError::BodyHashMismatch)
        );
        // Subject tamper breaks the signature.
        let mut bad2 = msg.clone();
        bad2.set("Subject", "Forged");
        assert_eq!(
            verify(&bad2, &ed_sig, None, Some(&ed.verifying_key())),
            Err(DkimError::SignatureInvalid)
        );
        // Added unsigned protected header is refused even though the
        // original signature still mathematically verifies.
        let mut bad3 = msg.clone();
        bad3.headers.push(crate::mime::Header {
            name: "Reply-To".into(),
            value: b" attacker@evil.example".to_vec(),
        });
        assert_eq!(
            verify(&bad3, &ed_sig, None, Some(&ed.verifying_key())),
            Err(DkimError::ProtectedHeaderUnsigned)
        );
        // Duplicate From refused at sign and verify time.
        let mut bad4 = msg.clone();
        bad4.headers.push(crate::mime::Header {
            name: "From".into(),
            value: b" attacker@evil.example".to_vec(),
        });
        assert_eq!(
            dual_sign(&bad4, "routmail.eu", "s1", &rsa, &ed).unwrap_err(),
            DkimError::DuplicateFrom
        );
        assert_eq!(
            verify(&bad4, &ed_sig, None, Some(&ed.verifying_key())),
            Err(DkimError::DuplicateFrom)
        );
    }

    #[test]
    fn small_rsa_key_refused() {
        let small =
            RsaPrivateKey::new(&mut rsa::rand_core::UnwrapErr(getrandom::SysRng), 1024).unwrap();
        let ed = SigningKey::from_bytes(&[7u8; 32]);
        assert_eq!(
            dual_sign(&test_msg(), "routmail.eu", "s1", &small, &ed).unwrap_err(),
            DkimError::KeyTooSmall
        );
    }

    #[test]
    fn srs_roundtrip_ttl_and_tamper() {
        let key = [5u8; 32];
        let addr = srs_mint(&key, "alice", "sender.example", "routmail.eu", 2000).unwrap();
        let local = addr.split('@').next().unwrap();
        assert_eq!(
            srs_open(&key, local, 1000).unwrap(),
            ("alice".into(), "sender.example".into())
        );
        assert_eq!(srs_open(&key, local, 2000), Err(SrsError::Expired));
        let forged = local.replace("alice", "mallory");
        assert_eq!(srs_open(&key, &forged, 1000), Err(SrsError::BadToken));
        assert_eq!(srs_open(&[6u8; 32], local, 1000), Err(SrsError::BadToken));
    }

    #[test]
    fn arc_chain_seal_verify_and_reorder() {
        let msg = test_msg();
        let k1 = SigningKey::from_bytes(&[11u8; 32]);
        let k2 = SigningKey::from_bytes(&[12u8; 32]);
        let i1 = arc_seal(
            &msg,
            "routmail.eu",
            "arc1",
            "mx.routmail.eu; dmarc=pass header.from=sender.example",
            &[],
            "none",
            &k1,
        )
        .unwrap();
        let i2 = arc_seal(
            &msg,
            "relay.example",
            "arc1",
            "mx.relay.example; dmarc=pass header.from=sender.example",
            std::slice::from_ref(&i1),
            "pass",
            &k2,
        )
        .unwrap();
        let chain = vec![i1.clone(), i2.clone()];
        arc_verify(&msg, &chain, &[k1.verifying_key(), k2.verifying_key()]).unwrap();
        // Reordered chain fails.
        assert!(arc_verify(&msg, &[i2, i1], &[k2.verifying_key(), k1.verifying_key()]).is_err());
        // Tampered auth-results breaks the seal.
        let mut bad = chain.clone();
        bad[0].auth_results = bad[0].auth_results.replace("dmarc=pass", "dmarc=fail");
        assert!(arc_verify(&msg, &bad, &[k1.verifying_key(), k2.verifying_key()]).is_err());
    }
}
