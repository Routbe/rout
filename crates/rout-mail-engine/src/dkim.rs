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
    /// A tag this engine's policy refuses on verify: `l=` (partial
    /// body), unknown `q=` method, `i=` outside `d=`, malformed
    /// `s=`/`d=`, or a `t=`/`x=` window that does not hold.
    TagPolicyViolation,
    /// `t=`/`x=` present but no clock supplied: temporal tags are
    /// never waved through unvalidated. Use `verify_at`.
    TemporalTagRequiresClock,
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
    // A duplicated protected header is ambiguous about which
    // instance a reader shows; the signer refuses rather than
    // signing the bottom one and leaving the top unsigned.
    for name in PROTECTED_HEADERS {
        if msg.get_all(name).len() > 1 {
            return Err(DkimError::ProtectedHeaderUnsigned);
        }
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
    if !valid_domain(domain) || !valid_selector(selector) {
        return Err(DkimError::TagPolicyViolation);
    }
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
    /// Every tag, in order, duplicates already rejected. DKIM
    /// tag policy (`check_dkim_tag_policy`) reads this; the ARC
    /// AMS path shares the parser but not the policy (its `i=`
    /// is an instance number, it has no `v=`).
    tags: Vec<(String, String)>,
    /// The header value with b= emptied, for signing-input rebuild.
    value_b_empty: String,
}

impl ParsedSig {
    fn tag(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Domain syntax for `d=`/`i=`: dot-separated LDH labels, at least
/// one dot, lowercase-normalised by the caller before checking.
fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Selector syntax for `s=`: a DNS sub-domain (dot-separated LDH
/// labels). Traversal shapes (`../../etc`), empty selectors and
/// anything that would change the `_domainkey` lookup name are
/// refused before any DNS query is built from it.
fn valid_selector(selector: &str) -> bool {
    !selector.is_empty()
        && selector.len() <= 253
        && selector.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_sig_header(value: &str) -> Result<ParsedSig, DkimError> {
    let mut tags: Vec<(String, String)> = Vec::new();
    let mut b_span = None;
    // Track byte offsets for the b= value so it can be emptied
    // byte-exactly (canonicalisation then handles the rest).
    let parts: Vec<&str> = value.split(';').collect();
    let mut offset = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        let part_start = offset;
        offset += part.len() + 1;
        if part.trim().is_empty() {
            // One trailing ';' is tolerated; an empty tag anywhere
            // else is ambiguity.
            if idx == parts.len() - 1 && idx > 0 {
                continue;
            }
            return Err(DkimError::MalformedSignatureHeader);
        }
        let Some((k, v)) = part.split_once('=') else {
            return Err(DkimError::MalformedSignatureHeader);
        };
        let (k, v) = (k.trim(), v.trim());
        // Tag names are exact lowercase tokens; a case-variant tag
        // is not the tag a stricter reader thinks it is.
        if k.is_empty()
            || !k.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            || !k
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(DkimError::MalformedSignatureHeader);
        }
        // Duplicate tags are invalid (RFC 6376 section 3.2): last-wins
        // here vs first-wins in another verifier is a signature
        // confusion primitive (duplicate a=/d=/b=).
        if tags.iter().any(|(name, _)| name == k) {
            return Err(DkimError::MalformedSignatureHeader);
        }
        if k == "b" {
            let eq = part.find('=').unwrap_or(0);
            b_span = Some((part_start + eq + 1, part_start + part.len()));
        }
        tags.push((k.to_string(), v.to_string()));
    }
    let get = |name: &str| tags.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    // c= is the one canonicalisation pair this engine speaks; a
    // present-but-different c= is unsupported here. A *missing* c=
    // defaults to simple/simple in RFC 6376, so DKIM policy
    // requires it explicitly (check_dkim_tag_policy); the ARC AMS
    // always emits it.
    if let Some(c) = get("c") {
        if c != "relaxed/relaxed" {
            return Err(DkimError::UnsupportedAlgorithm);
        }
    }
    let (algorithm, domain, h_list, bh, b, (bs, be)) =
        match (get("a"), get("d"), get("h"), get("bh"), get("b"), b_span) {
            (Some(a), Some(d), Some(h), Some(bh), Some(b), Some(span)) => (
                a,
                d.to_ascii_lowercase(),
                h.split(':')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .collect::<Vec<_>>(),
                bh,
                b,
                span,
            ),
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
        tags,
        value_b_empty,
    })
}

/// DKIM verify-side tag policy. The signer emits exactly
/// `v=1; a=...; c=relaxed/relaxed; d=...; s=...; h=...; bh=...; b=`,
/// so anything outside that shape is either a different signer
/// whose choices must still be safe, or an attack:
///
/// - `v=` must be present and `1`.
/// - `c=` must be present: missing means RFC-default simple/simple,
///   which this engine does not implement; treating it as relaxed
///   verifies a different canonicalisation than the signer used.
/// - `l=` is refused outright: a partial-body signature leaves
///   appended content unsigned-but-presented-as-authenticated.
/// - `q=` must be `dns/txt` when present (the only query method).
/// - `i=` identity domain must be `d=` or a subdomain of it.
/// - `s=`/`d=` must be syntactically valid before they are used
///   to build a DNS lookup or an alignment decision.
/// - `t=`/`x=` are validated against the caller-supplied clock
///   (`verify_at`); without a clock they are refused, never
///   ignored. `t=` gets 300s of clock-skew allowance.
/// - `h=` entries must be non-empty header names.
fn check_dkim_tag_policy(parsed: &ParsedSig, now: Option<u64>) -> Result<(), DkimError> {
    // v=1 must be the FIRST tag (RFC 6376 section 3.5), as the
    // canonical verifier already requires; a v= buried later is a
    // parser-differential shape, not a signature this engine emits.
    if parsed.tags.first().map(|(k, v)| (k.as_str(), v.as_str())) != Some(("v", "1")) {
        return Err(DkimError::TagPolicyViolation);
    }
    if parsed.tag("c") != Some("relaxed/relaxed") {
        return Err(DkimError::TagPolicyViolation);
    }
    if parsed.tag("l").is_some() {
        return Err(DkimError::TagPolicyViolation);
    }
    if let Some(q) = parsed.tag("q") {
        if q != "dns/txt" {
            return Err(DkimError::TagPolicyViolation);
        }
    }
    if !valid_domain(&parsed.domain) {
        return Err(DkimError::TagPolicyViolation);
    }
    match parsed.tag("s") {
        Some(selector) if valid_selector(selector) => {}
        _ => return Err(DkimError::TagPolicyViolation),
    }
    if let Some(identity) = parsed.tag("i") {
        let Some((_, id_domain)) = identity.rsplit_once('@') else {
            return Err(DkimError::TagPolicyViolation);
        };
        let id_domain = id_domain.trim().to_ascii_lowercase();
        if id_domain != parsed.domain
            && !id_domain
                .strip_suffix(&parsed.domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return Err(DkimError::TagPolicyViolation);
        }
    }
    if parsed.h_list.is_empty()
        || parsed
            .h_list
            .iter()
            .any(|h| h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return Err(DkimError::TagPolicyViolation);
    }
    let parse_time = |name: &str| -> Result<Option<u64>, DkimError> {
        match parsed.tag(name) {
            None => Ok(None),
            Some(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => v
                .parse::<u64>()
                .map(Some)
                .map_err(|_| DkimError::TagPolicyViolation),
            Some(_) => Err(DkimError::TagPolicyViolation),
        }
    };
    let t = parse_time("t")?;
    let x = parse_time("x")?;
    if t.is_some() || x.is_some() {
        let Some(now) = now else {
            return Err(DkimError::TemporalTagRequiresClock);
        };
        if t.is_some_and(|t| t > now.saturating_add(300)) {
            return Err(DkimError::TagPolicyViolation);
        }
        if x.is_some_and(|x| x <= now) {
            return Err(DkimError::TagPolicyViolation);
        }
        if let (Some(t), Some(x)) = (t, x) {
            // x == t is a zero-length window; dkim_verify already
            // treats x <= t as malformed, keep both verifiers equal.
            if x <= t {
                return Err(DkimError::TagPolicyViolation);
            }
        }
    }
    Ok(())
}

fn check_protected(msg: &Message, parsed: &ParsedSig) -> Result<(), DkimError> {
    let from_count = msg.get_all("from").len();
    if from_count == 0 {
        return Err(DkimError::MissingFrom);
    }
    if from_count > 1 {
        return Err(DkimError::DuplicateFrom);
    }
    // Oversigning rule: every instance present in the message must
    // be covered by an h= entry. Signing selects the bottom-most
    // instance, so a second Subject prepended above the signed one
    // is unsigned content a reader shows first; h= listing the
    // name once does not cover it. (h= listing a name *more* times
    // than it occurs is proper oversigning of an absent instance
    // and stays allowed.)
    for name in PROTECTED_HEADERS {
        let present = msg.get_all(name).len();
        let signed = parsed.h_list.iter().filter(|h| *h == name).count();
        if present > signed {
            return Err(DkimError::ProtectedHeaderUnsigned);
        }
    }
    // Same rule for any other signed header name.
    for name in &parsed.h_list {
        let present = msg.get_all(name).len();
        let signed = parsed.h_list.iter().filter(|h| *h == name).count();
        if present > signed {
            return Err(DkimError::ProtectedHeaderUnsigned);
        }
    }
    Ok(())
}

/// Verify one DKIM-Signature header value against the message.
/// Exactly one of the two keys must match the a= algorithm.
///
/// Signatures carrying `t=`/`x=` temporal tags are refused here
/// ([`DkimError::TemporalTagRequiresClock`]): this crate owns no
/// clock, and ignoring a validity window is not an option. Callers
/// that accept temporal tags use [`verify_at`] with their clock.
pub fn verify(
    msg: &Message,
    sig_header_value: &str,
    rsa_key: Option<&RsaPublicKey>,
    ed_key: Option<&VerifyingKey>,
) -> Result<String, DkimError> {
    verify_inner(msg, sig_header_value, rsa_key, ed_key, None)
}

/// [`verify`] with the caller's clock (unix seconds) for `t=`/`x=`
/// validation: `t=` more than 300s in the future, `x=` at or
/// before `now`, or `x=` before `t=` are all refused.
pub fn verify_at(
    msg: &Message,
    sig_header_value: &str,
    rsa_key: Option<&RsaPublicKey>,
    ed_key: Option<&VerifyingKey>,
    now: u64,
) -> Result<String, DkimError> {
    verify_inner(msg, sig_header_value, rsa_key, ed_key, Some(now))
}

fn verify_inner(
    msg: &Message,
    sig_header_value: &str,
    rsa_key: Option<&RsaPublicKey>,
    ed_key: Option<&VerifyingKey>,
    now: Option<u64>,
) -> Result<String, DkimError> {
    let parsed = parse_sig_header(sig_header_value)?;
    check_dkim_tag_policy(&parsed, now)?;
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
    // Preserved from #367 during the red-team DKIM tag-policy port:
    // the vendored fix predates this scope correction.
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
        // (Not DKIM tag policy: AMS i= is the instance number and
        // there is no v=; but a partial-body l= is refused here
        // exactly as in DKIM.)
        let parsed = parse_sig_header(&inst.message_signature).map_err(ArcError::Dkim)?;
        if parsed.tag("l").is_some() {
            return Err(ArcError::Dkim(DkimError::TagPolicyViolation));
        }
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
    #[test]
    fn tag_policy_and_oversigning_refused() {
        let msg = test_msg();
        let rsa = rsa_key();
        let ed = SigningKey::from_bytes(&[7u8; 32]);
        let (_, ed_sig) = dual_sign(&msg, "sender.example", "s1", &rsa, &ed).unwrap();
        // Policy runs before signature math, so inserting a refused
        // tag is a policy error, not a signature error.
        for evil in [
            ed_sig.replace("; h=", "; l=0; h="),
            ed_sig.replace("v=1;", "v=2;"),
            ed_sig.replace("c=relaxed/relaxed; ", ""),
            ed_sig.replace("; h=", "; i=@evil.example; h="),
            ed_sig.replace("; h=", "; q=evil/method; h="),
            ed_sig.replace("s=s1;", "s=../../etc;"),
            // v= not first.
            ed_sig
                .replacen("v=1; a=", "a=", 1)
                .replace("; h=", "; v=1; h="),
        ] {
            assert_eq!(
                verify(&msg, &evil, None, Some(&ed.verifying_key())),
                Err(DkimError::TagPolicyViolation),
                "evil={evil}"
            );
        }
        assert_eq!(
            verify(
                &msg,
                &format!("{ed_sig}; d=evil.example"),
                None,
                Some(&ed.verifying_key())
            ),
            Err(DkimError::MalformedSignatureHeader)
        );
        // Temporal tags: refused without a clock, honoured with one.
        let temporal = ed_sig.replace("; h=", "; t=1000000000; x=2000000000; h=");
        assert_eq!(
            verify(&msg, &temporal, None, Some(&ed.verifying_key())),
            Err(DkimError::TemporalTagRequiresClock)
        );
        // (Signature no longer matches after the edit, so verify_at
        // must get past policy and fail on the signature itself.)
        assert_eq!(
            verify_at(
                &msg,
                &temporal,
                None,
                Some(&ed.verifying_key()),
                1_500_000_000
            ),
            Err(DkimError::SignatureInvalid)
        );
        assert_eq!(
            verify_at(
                &msg,
                &temporal,
                None,
                Some(&ed.verifying_key()),
                2_500_000_000
            ),
            Err(DkimError::TagPolicyViolation)
        );
        // Zero-length window x == t is refused even with a clock
        // inside the t= skew allowance.
        let zero_window = ed_sig.replace("; h=", "; t=1500000000; x=1500000000; h=");
        assert_eq!(
            verify_at(
                &msg,
                &zero_window,
                None,
                Some(&ed.verifying_key()),
                1_500_000_000
            ),
            Err(DkimError::TagPolicyViolation)
        );
        // Duplicate Subject prepended above the signed one: unsigned
        // instance a reader shows first.
        let mut dup = msg.clone();
        dup.prepend("Subject", "evil second subject");
        assert_eq!(
            verify(&dup, &ed_sig, None, Some(&ed.verifying_key())),
            Err(DkimError::ProtectedHeaderUnsigned)
        );
    }
}
