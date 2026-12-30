//! RFC 6376 + RFC 8463 DKIM verification, all canonicalisations
//! (ROUT / Delplanche).
//!
//! The original [`crate::dkim`] module signs/verifies
//! relaxed/relaxed only (the pair ROUT emits). This module is the
//! receiving side: it verifies `simple/simple`, `simple/relaxed`,
//! `relaxed/simple` and `relaxed/relaxed`, RSA-2048+ and Ed25519,
//! with the DNS TXT key record parsed here (Sans-IO: the caller
//! fetches `<selector>._domainkey.<domain>` TXT).
//!
//! Fail-closed rules beyond bare RFC 6376, all documented as ROUT
//! policy where they exceed the RFC:
//! * `l=` (body length) is always rejected — it lets a relay
//!   append unsigned body content under a valid signature.
//! * Duplicate singleton/critical headers (From, To, Cc, Subject,
//!   Date, Message-ID, Reply-To, MIME-Version, Content-Type,
//!   In-Reply-To) are rejected even if the signature verifies:
//!   two parsers disagreeing about which instance is "the" header
//!   is the classic DKIM display-spoof.
//! * Duplicate tags in the signature or key record, `v=` not
//!   first, unknown `q=`, expired `x=`, future `t=`, `i=` outside
//!   `d=`, revoked keys (empty `p=`), RSA < 2048 bits, even or
//!   tiny RSA exponents, and `rsa-sha1` are rejected.
//! * [`DkimPolicy::RoutStrict`] additionally requires every
//!   present protected header to be signed (see
//!   [`crate::dkim::PROTECTED_HEADERS`]).

use crate::dkim::{canon_body_relaxed, canon_header_relaxed, PROTECTED_HEADERS};
use crate::mime::Message;
use crate::util::{b64_decode, b64_encode, ct_eq, sha256, valid_domain};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::{SignatureEncoding, Signer as RsaSigner, Verifier as RsaVerifier};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};

pub const SINGLETON_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "reply-to",
    "mime-version",
    "content-type",
    "in-reply-to",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canon {
    Simple,
    Relaxed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimPolicy {
    /// RFC 6376 as written (plus the always-on rejections above).
    Rfc6376,
    /// ROUT: protected headers present must be signed.
    RoutStrict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimVerifyError {
    MalformedSignature,
    MalformedKeyRecord,
    UnsupportedAlgorithm,
    BodyLengthTagRejected,
    DuplicateCriticalHeader,
    MissingFrom,
    FromNotSigned,
    ProtectedHeaderUnsigned,
    BodyHashMismatch,
    SignatureInvalid,
    KeyTooSmall,
    KeyRevoked,
    TestingKey,
    Expired,
    IdentityOutsideDomain,
}

#[derive(Debug, Clone)]
pub enum DkimKey {
    Rsa(Box<RsaPublicKey>),
    Ed25519(VerifyingKey),
}

#[derive(Debug, Clone)]
pub struct ParsedKeyRecord {
    pub key: DkimKey,
    pub testing: bool,
}

// ------------------------------------------------------------------
// Canonicalisation
// ------------------------------------------------------------------

#[must_use]
pub fn canon_header(canon: Canon, name: &str, raw_value: &[u8]) -> Vec<u8> {
    match canon {
        Canon::Relaxed => canon_header_relaxed(name, raw_value),
        Canon::Simple => {
            let mut out = Vec::with_capacity(name.len() + raw_value.len() + 3);
            out.extend_from_slice(name.as_bytes());
            out.push(b':');
            out.extend_from_slice(raw_value);
            out.extend_from_slice(b"\r\n");
            out
        }
    }
}

#[must_use]
pub fn canon_body(canon: Canon, body: &[u8]) -> Vec<u8> {
    match canon {
        Canon::Relaxed => canon_body_relaxed(body),
        Canon::Simple => {
            // RFC 6376 §3.4.3: ignore empty lines at the end; a
            // body with no trailing CRLF gains one; an empty body
            // canonicalises to a single CRLF.
            let mut end = body.len();
            loop {
                if end >= 2 && &body[end - 2..end] == b"\r\n" {
                    // Strip one trailing CRLF, then check whether
                    // what remains ends with an empty line.
                    let prev = end - 2;
                    if prev == 0 || (prev >= 2 && &body[prev - 2..prev] == b"\r\n") {
                        end = prev;
                        if end == 0 {
                            break;
                        }
                        continue;
                    }
                    break;
                }
                break;
            }
            let mut out = body[..end].to_vec();
            if !out.ends_with(b"\r\n") {
                out.extend_from_slice(b"\r\n");
            }
            out
        }
    }
}

/// Signing input for a signature-like header (`DKIM-Signature`,
/// `ARC-Message-Signature`, `ARC-Seal` with an explicit h= list
/// variant in [`crate::arc_chain`]). Headers are taken bottom-up;
/// an h= name with no remaining occurrence hashes as an empty
/// header (oversigning), per RFC 6376 §5.4.
pub(crate) fn signing_input_pub(
    msg: &Message,
    h_list: &[String],
    sig_name: &str,
    sig_value_b_empty: &str,
    canon: Canon,
) -> Vec<u8> {
    let mut used = vec![false; msg.headers.len()];
    let mut out = Vec::new();
    for name in h_list {
        let mut found = false;
        for idx in (0..msg.headers.len()).rev() {
            if !used[idx] && msg.headers[idx].name_lc() == *name {
                used[idx] = true;
                out.extend_from_slice(&canon_header(
                    canon,
                    &msg.headers[idx].name,
                    &msg.headers[idx].value,
                ));
                found = true;
                break;
            }
        }
        if !found {
            out.extend_from_slice(&canon_header(canon, name, b""));
        }
    }
    let sig = canon_header(canon, sig_name, sig_value_b_empty.as_bytes());
    out.extend_from_slice(&sig[..sig.len() - 2]);
    out
}

// ------------------------------------------------------------------
// Tag-list parsing (strict: duplicate tags rejected)
// ------------------------------------------------------------------

pub(crate) struct TagList {
    pub tags: Vec<(String, String)>,
    /// Byte span of the b= value inside the original string.
    pub b_span: Option<(usize, usize)>,
}

pub(crate) fn parse_tag_list(value: &str) -> Result<TagList, DkimVerifyError> {
    let mut tags: Vec<(String, String)> = Vec::new();
    let mut b_span = None;
    let mut offset = 0usize;
    for part in value.split(';') {
        let part_start = offset;
        offset += part.len() + 1;
        if part.trim().is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or(DkimVerifyError::MalformedSignature)?;
        let k = k.trim().to_ascii_lowercase();
        if k.is_empty()
            || !k
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(DkimVerifyError::MalformedSignature);
        }
        if tags.iter().any(|(existing, _)| *existing == k) {
            return Err(DkimVerifyError::MalformedSignature);
        }
        if k == "b" {
            let eq = part.find('=').ok_or(DkimVerifyError::MalformedSignature)?;
            b_span = Some((part_start + eq + 1, part_start + part.len()));
        }
        tags.push((k, v.trim().to_string()));
    }
    Ok(TagList { tags, b_span })
}

impl TagList {
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub(crate) fn require(&self, name: &str) -> Result<&str, DkimVerifyError> {
        self.get(name).ok_or(DkimVerifyError::MalformedSignature)
    }
}

#[derive(Debug, Clone)]
pub struct ParsedSignature {
    pub algorithm: String,
    pub domain: String,
    pub selector: String,
    pub identity: Option<String>,
    pub header_canon: Canon,
    pub body_canon: Canon,
    pub h_list: Vec<String>,
    pub bh_b64: String,
    pub b_b64: String,
    pub value_b_empty: String,
    pub timestamp: Option<u64>,
    pub expiry: Option<u64>,
}

pub fn parse_signature(value: &str) -> Result<ParsedSignature, DkimVerifyError> {
    let tl = parse_tag_list(value)?;
    // v=1 must be the first tag (RFC 6376 §3.5).
    match tl.tags.first() {
        Some((k, v)) if k == "v" && v == "1" => {}
        _ => return Err(DkimVerifyError::MalformedSignature),
    }
    if tl.get("l").is_some() {
        return Err(DkimVerifyError::BodyLengthTagRejected);
    }
    if let Some(q) = tl.get("q") {
        if !q.eq_ignore_ascii_case("dns/txt") {
            return Err(DkimVerifyError::UnsupportedAlgorithm);
        }
    }
    let algorithm = tl.require("a")?.to_ascii_lowercase();
    if algorithm != "rsa-sha256" && algorithm != "ed25519-sha256" {
        return Err(DkimVerifyError::UnsupportedAlgorithm);
    }
    let domain = tl.require("d")?.to_ascii_lowercase();
    if !valid_domain(&domain) {
        return Err(DkimVerifyError::MalformedSignature);
    }
    let selector = tl.require("s")?.to_ascii_lowercase();
    if selector.is_empty()
        || !selector
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
    {
        return Err(DkimVerifyError::MalformedSignature);
    }
    let (header_canon, body_canon) = match tl.get("c") {
        None => (Canon::Simple, Canon::Simple),
        Some(c) => {
            let c = c.to_ascii_lowercase();
            let (h, b) = match c.split_once('/') {
                Some((h, b)) => (h, b),
                None => (c.as_str(), "simple"),
            };
            let parse = |s: &str| match s {
                "simple" => Ok(Canon::Simple),
                "relaxed" => Ok(Canon::Relaxed),
                _ => Err(DkimVerifyError::UnsupportedAlgorithm),
            };
            (parse(h)?, parse(b)?)
        }
    };
    let h_raw = tl.require("h")?;
    let h_list: Vec<String> = h_raw
        .split(':')
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    if h_list.is_empty() || h_list.iter().any(|h| h.is_empty()) {
        return Err(DkimVerifyError::MalformedSignature);
    }
    if !h_list.iter().any(|h| h == "from") {
        return Err(DkimVerifyError::FromNotSigned);
    }
    let bh_b64 = tl.require("bh")?.to_string();
    let bh = b64_decode(&bh_b64).ok_or(DkimVerifyError::MalformedSignature)?;
    if bh.len() != 32 {
        return Err(DkimVerifyError::MalformedSignature);
    }
    let b_b64 = tl.require("b")?.to_string();
    if b64_decode(&b_b64).is_none() {
        return Err(DkimVerifyError::MalformedSignature);
    }
    let identity = tl.get("i").map(|s| s.to_ascii_lowercase());
    if let Some(id) = &identity {
        let id_domain = id.rsplit('@').next().unwrap_or("");
        if id_domain != domain && !id_domain.ends_with(&format!(".{domain}")) {
            return Err(DkimVerifyError::IdentityOutsideDomain);
        }
    }
    let parse_time = |name: &str| -> Result<Option<u64>, DkimVerifyError> {
        match tl.get(name) {
            None => Ok(None),
            Some(v) => v
                .parse::<u64>()
                .map(Some)
                .map_err(|_| DkimVerifyError::MalformedSignature),
        }
    };
    let timestamp = parse_time("t")?;
    let expiry = parse_time("x")?;
    if let (Some(t), Some(x)) = (timestamp, expiry) {
        if x <= t {
            return Err(DkimVerifyError::MalformedSignature);
        }
    }
    let (bs, be) = tl.b_span.ok_or(DkimVerifyError::MalformedSignature)?;
    let mut value_b_empty = value.to_string();
    value_b_empty.replace_range(bs..be, "");
    Ok(ParsedSignature {
        algorithm,
        domain,
        selector,
        identity,
        header_canon,
        body_canon,
        h_list,
        bh_b64,
        b_b64,
        value_b_empty,
        timestamp,
        expiry,
    })
}

// ------------------------------------------------------------------
// DNS TXT key record (RFC 6376 §3.6.1, RFC 8463 §4)
// ------------------------------------------------------------------

pub fn parse_key_record(txt: &str) -> Result<ParsedKeyRecord, DkimVerifyError> {
    let tl = parse_tag_list(txt).map_err(|_| DkimVerifyError::MalformedKeyRecord)?;
    if let Some((k, v)) = tl.tags.first() {
        if k == "v" && !v.eq_ignore_ascii_case("DKIM1") {
            return Err(DkimVerifyError::MalformedKeyRecord);
        }
    }
    if let Some(h) = tl.get("h") {
        if !h
            .split(':')
            .any(|a| a.trim().eq_ignore_ascii_case("sha256"))
        {
            return Err(DkimVerifyError::UnsupportedAlgorithm);
        }
    }
    if let Some(s) = tl.get("s") {
        if !s
            .split(':')
            .any(|t| t.trim() == "*" || t.trim().eq_ignore_ascii_case("email"))
        {
            return Err(DkimVerifyError::MalformedKeyRecord);
        }
    }
    if let Some(g) = tl.get("g") {
        if g.trim() != "*" {
            // Granularity restrictions need identity matching we
            // refuse to guess at: fail closed.
            return Err(DkimVerifyError::MalformedKeyRecord);
        }
    }
    let testing = tl
        .get("t")
        .is_some_and(|t| t.split(':').any(|f| f.trim().eq_ignore_ascii_case("y")));
    let p = tl.get("p").ok_or(DkimVerifyError::MalformedKeyRecord)?;
    if p.trim().is_empty() {
        return Err(DkimVerifyError::KeyRevoked);
    }
    let der = b64_decode(p).ok_or(DkimVerifyError::MalformedKeyRecord)?;
    let k = tl.get("k").unwrap_or("rsa").to_ascii_lowercase();
    let key = match k.as_str() {
        "rsa" => {
            let pubkey = RsaPublicKey::from_public_key_der(&der)
                .or_else(|_| RsaPublicKey::from_pkcs1_der(&der))
                .map_err(|_| DkimVerifyError::MalformedKeyRecord)?;
            check_rsa_key(&pubkey)?;
            DkimKey::Rsa(Box::new(pubkey))
        }
        "ed25519" => {
            let bytes: [u8; 32] = der
                .as_slice()
                .try_into()
                .map_err(|_| DkimVerifyError::MalformedKeyRecord)?;
            DkimKey::Ed25519(
                VerifyingKey::from_bytes(&bytes)
                    .map_err(|_| DkimVerifyError::MalformedKeyRecord)?,
            )
        }
        _ => return Err(DkimVerifyError::UnsupportedAlgorithm),
    };
    Ok(ParsedKeyRecord { key, testing })
}

fn check_rsa_key(key: &RsaPublicKey) -> Result<(), DkimVerifyError> {
    if key.n().bit_width() < 2048 {
        return Err(DkimVerifyError::KeyTooSmall);
    }
    let e = key.e();
    // e must be odd and >= 3 (e=1 / even e are forgery-enabling).
    let e_odd = e.as_words().first().is_some_and(|w| w & 1 == 1);
    if e.bit_width() < 2 || !e_odd {
        return Err(DkimVerifyError::MalformedKeyRecord);
    }
    Ok(())
}

// ------------------------------------------------------------------
// Verification
// ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimVerified {
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
}

pub fn verify_dkim(
    msg: &Message,
    sig_header_value: &str,
    key_record_txt: &str,
    now_unix: u64,
    policy: DkimPolicy,
) -> Result<DkimVerified, DkimVerifyError> {
    let parsed = parse_signature(sig_header_value)?;
    let record = parse_key_record(key_record_txt)?;
    if record.testing {
        return Err(DkimVerifyError::TestingKey);
    }
    verify_parsed(msg, &parsed, &record.key, now_unix, policy)
}

pub(crate) fn verify_parsed(
    msg: &Message,
    parsed: &ParsedSignature,
    key: &DkimKey,
    now_unix: u64,
    policy: DkimPolicy,
) -> Result<DkimVerified, DkimVerifyError> {
    check_singletons(msg)?;
    if msg.get_all("from").is_empty() {
        return Err(DkimVerifyError::MissingFrom);
    }
    if policy == DkimPolicy::RoutStrict {
        for name in PROTECTED_HEADERS {
            if !msg.get_all(name).is_empty() && !parsed.h_list.iter().any(|h| h == name) {
                return Err(DkimVerifyError::ProtectedHeaderUnsigned);
            }
        }
    }
    if let Some(x) = parsed.expiry {
        if now_unix >= x {
            return Err(DkimVerifyError::Expired);
        }
    }
    if let Some(t) = parsed.timestamp {
        // Small clock-skew allowance; a signature from the future
        // beyond it is not trustworthy.
        if t > now_unix.saturating_add(300) {
            return Err(DkimVerifyError::MalformedSignature);
        }
    }
    let bh = b64_encode(&sha256(&canon_body(parsed.body_canon, &msg.body)));
    if !ct_eq(bh.as_bytes(), parsed.bh_b64.as_bytes()) {
        return Err(DkimVerifyError::BodyHashMismatch);
    }
    let input = signing_input_pub(
        msg,
        &parsed.h_list,
        "DKIM-Signature",
        &parsed.value_b_empty,
        parsed.header_canon,
    );
    verify_signature_bytes(&parsed.algorithm, key, &input, &parsed.b_b64)?;
    Ok(DkimVerified {
        domain: parsed.domain.clone(),
        selector: parsed.selector.clone(),
        algorithm: parsed.algorithm.clone(),
    })
}

pub(crate) fn check_singletons(msg: &Message) -> Result<(), DkimVerifyError> {
    for name in SINGLETON_HEADERS {
        if msg.get_all(name).len() > 1 {
            return Err(DkimVerifyError::DuplicateCriticalHeader);
        }
    }
    Ok(())
}

pub(crate) fn verify_signature_bytes(
    algorithm: &str,
    key: &DkimKey,
    input: &[u8],
    b_b64: &str,
) -> Result<(), DkimVerifyError> {
    let sig_bytes = b64_decode(b_b64).ok_or(DkimVerifyError::MalformedSignature)?;
    match (algorithm, key) {
        ("rsa-sha256", DkimKey::Rsa(pubkey)) => {
            check_rsa_key(pubkey)?;
            let verifying = RsaVerifyingKey::<sha2_11::Sha256>::new((**pubkey).clone());
            let sig = RsaSignature::try_from(sig_bytes.as_slice())
                .map_err(|_| DkimVerifyError::SignatureInvalid)?;
            verifying
                .verify(input, &sig)
                .map_err(|_| DkimVerifyError::SignatureInvalid)
        }
        ("ed25519-sha256", DkimKey::Ed25519(pubkey)) => {
            let sig = EdSignature::from_slice(&sig_bytes)
                .map_err(|_| DkimVerifyError::SignatureInvalid)?;
            // RFC 8463: sign/verify over SHA-256 of canonicalised data.
            pubkey
                .verify(&sha256(input), &sig)
                .map_err(|_| DkimVerifyError::SignatureInvalid)
        }
        _ => Err(DkimVerifyError::UnsupportedAlgorithm),
    }
}

// ------------------------------------------------------------------
// Signing (all canonicalisations; ROUT emits relaxed/relaxed via
// crate::dkim, this exists so verification is testable end-to-end
// and so ARC can share the mechanics)
// ------------------------------------------------------------------

pub enum DkimSigningKey<'a> {
    Rsa(&'a RsaPrivateKey),
    Ed25519(&'a SigningKey),
}

pub fn sign_dkim(
    msg: &Message,
    domain: &str,
    selector: &str,
    header_canon: Canon,
    body_canon: Canon,
    h_list: &[&str],
    key: &DkimSigningKey<'_>,
) -> Result<String, DkimVerifyError> {
    check_singletons(msg)?;
    if msg.get_all("from").is_empty() {
        return Err(DkimVerifyError::MissingFrom);
    }
    let canon_name = |c: Canon| match c {
        Canon::Simple => "simple",
        Canon::Relaxed => "relaxed",
    };
    let algorithm = match key {
        DkimSigningKey::Rsa(_) => "rsa-sha256",
        DkimSigningKey::Ed25519(_) => "ed25519-sha256",
    };
    let bh = b64_encode(&sha256(&canon_body(body_canon, &msg.body)));
    let h_joined = h_list.join(":");
    let empty = format!(
        "v=1; a={algorithm}; c={}/{}; d={domain}; s={selector}; h={h_joined}; bh={bh}; b=",
        canon_name(header_canon),
        canon_name(body_canon)
    );
    let h_owned: Vec<String> = h_list.iter().map(|s| s.to_ascii_lowercase()).collect();
    let input = signing_input_pub(msg, &h_owned, "DKIM-Signature", &empty, header_canon);
    let sig_b64 = match key {
        DkimSigningKey::Rsa(privkey) => {
            if privkey.n().bit_width() < 2048 {
                return Err(DkimVerifyError::KeyTooSmall);
            }
            let signing = RsaSigningKey::<sha2_11::Sha256>::new((*privkey).clone());
            b64_encode(&signing.sign(&input).to_bytes())
        }
        DkimSigningKey::Ed25519(privkey) => b64_encode(&privkey.sign(&sha256(&input)).to_bytes()),
    };
    Ok(format!("{empty}{sig_b64}"))
}

/// DNS TXT value for an Ed25519 key (RFC 8463 §4).
#[must_use]
pub fn ed25519_key_record(key: &VerifyingKey) -> String {
    format!("v=DKIM1; k=ed25519; p={}", b64_encode(key.as_bytes()))
}

/// DNS TXT value for an RSA key (SubjectPublicKeyInfo DER).
pub fn rsa_key_record(key: &RsaPublicKey) -> Result<String, DkimVerifyError> {
    use rsa::pkcs8::EncodePublicKey;
    let der = key
        .to_public_key_der()
        .map_err(|_| DkimVerifyError::MalformedKeyRecord)?;
    Ok(format!("v=DKIM1; k=rsa; p={}", b64_encode(der.as_bytes())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn test_msg() -> Message {
        Message::parse(
            b"From: Alice <alice@sender.example>\r\nTo: bob@routmail.eu\r\nSubject:  Hello   world \r\nDate: Tue, 29 Dec 2026 01:00:00 +0100\r\nMessage-ID: <m1@sender.example>\r\n\r\nHello  world  \r\nsecond\tline\r\n\r\n\r\n",
        )
        .unwrap()
    }

    #[test]
    fn body_canon_simple_vs_relaxed() {
        assert_eq!(canon_body(Canon::Simple, b""), b"\r\n");
        assert_eq!(canon_body(Canon::Simple, b"abc"), b"abc\r\n");
        assert_eq!(canon_body(Canon::Simple, b"abc\r\n\r\n\r\n"), b"abc\r\n");
        assert_eq!(canon_body(Canon::Simple, b"a  b \r\n"), b"a  b \r\n");
        assert_eq!(canon_body(Canon::Relaxed, b"a  b \r\n"), b"a b\r\n");
        assert_eq!(
            canon_header(Canon::Simple, "Subject", b"  Hello   world "),
            b"Subject:  Hello   world \r\n"
        );
    }

    #[test]
    fn all_canonicalisations_ed25519() {
        let msg = test_msg();
        let ed = SigningKey::from_bytes(&[9u8; 32]);
        let record = ed25519_key_record(&ed.verifying_key());
        for hc in [Canon::Simple, Canon::Relaxed] {
            for bc in [Canon::Simple, Canon::Relaxed] {
                let sig = sign_dkim(
                    &msg,
                    "sender.example",
                    "s1",
                    hc,
                    bc,
                    &["from", "to", "subject", "date", "message-id"],
                    &DkimSigningKey::Ed25519(&ed),
                )
                .unwrap();
                let verified =
                    verify_dkim(&msg, &sig, &record, 1_800_000_000, DkimPolicy::RoutStrict)
                        .unwrap();
                assert_eq!(verified.domain, "sender.example");
                // Tampered body fails for every pair.
                let mut bad = msg.clone();
                bad.body = b"forged\r\n".to_vec();
                assert_eq!(
                    verify_dkim(&bad, &sig, &record, 1_800_000_000, DkimPolicy::Rfc6376),
                    Err(DkimVerifyError::BodyHashMismatch)
                );
            }
        }
    }

    #[test]
    fn rsa_roundtrip_and_key_record() {
        let msg = test_msg();
        let rsa =
            RsaPrivateKey::new(&mut rsa::rand_core::UnwrapErr(getrandom::SysRng), 2048).unwrap();
        let record = rsa_key_record(&rsa.to_public_key()).unwrap();
        let sig = sign_dkim(
            &msg,
            "sender.example",
            "rsa1",
            Canon::Relaxed,
            Canon::Simple,
            &["from", "to", "subject"],
            &DkimSigningKey::Rsa(&rsa),
        )
        .unwrap();
        assert!(verify_dkim(&msg, &sig, &record, 1_800_000_000, DkimPolicy::Rfc6376).is_ok());
        // Small RSA key refused at sign and at key-record parse.
        let small =
            RsaPrivateKey::new(&mut rsa::rand_core::UnwrapErr(getrandom::SysRng), 1024).unwrap();
        assert_eq!(
            sign_dkim(
                &msg,
                "sender.example",
                "rsa1",
                Canon::Relaxed,
                Canon::Relaxed,
                &["from"],
                &DkimSigningKey::Rsa(&small)
            ),
            Err(DkimVerifyError::KeyTooSmall)
        );
        let small_record = rsa_key_record(&small.to_public_key()).unwrap();
        assert_eq!(
            parse_key_record(&small_record).unwrap_err(),
            DkimVerifyError::KeyTooSmall
        );
    }

    #[test]
    fn rejections_l_duplicate_critical_revoked_testing() {
        let msg = test_msg();
        let ed = SigningKey::from_bytes(&[9u8; 32]);
        let record = ed25519_key_record(&ed.verifying_key());
        let sig = sign_dkim(
            &msg,
            "sender.example",
            "s1",
            Canon::Relaxed,
            Canon::Relaxed,
            &["from", "to", "subject", "date", "message-id"],
            &DkimSigningKey::Ed25519(&ed),
        )
        .unwrap();
        // l= injected.
        let with_l = sig.replace("bh=", "l=5; bh=");
        assert_eq!(
            verify_dkim(&msg, &with_l, &record, 1_800_000_000, DkimPolicy::Rfc6376),
            Err(DkimVerifyError::BodyLengthTagRejected)
        );
        // Duplicate Subject (critical singleton) added downstream.
        let mut dup = msg.clone();
        dup.headers.push(crate::mime::Header {
            name: "Subject".into(),
            value: b" Forged".to_vec(),
        });
        assert_eq!(
            verify_dkim(&dup, &sig, &record, 1_800_000_000, DkimPolicy::Rfc6376),
            Err(DkimVerifyError::DuplicateCriticalHeader)
        );
        // Duplicate tag in signature.
        let dup_tag = sig.replace("d=sender.example", "d=sender.example; d=evil.example");
        assert!(verify_dkim(&msg, &dup_tag, &record, 1_800_000_000, DkimPolicy::Rfc6376).is_err());
        // Revoked + testing key records.
        assert_eq!(
            parse_key_record("v=DKIM1; k=ed25519; p=").unwrap_err(),
            DkimVerifyError::KeyRevoked
        );
        let testing = format!(
            "v=DKIM1; k=ed25519; t=y; p={}",
            b64_encode(ed.verifying_key().as_bytes())
        );
        assert_eq!(
            verify_dkim(&msg, &sig, &testing, 1_800_000_000, DkimPolicy::Rfc6376),
            Err(DkimVerifyError::TestingKey)
        );
        // rsa-sha1 refused.
        let sha1 = sig.replace("ed25519-sha256", "rsa-sha1");
        assert_eq!(
            verify_dkim(&msg, &sha1, &record, 1_800_000_000, DkimPolicy::Rfc6376),
            Err(DkimVerifyError::UnsupportedAlgorithm)
        );
    }
}
