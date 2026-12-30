//! RFC 9421 HTTP Message Signatures — ROUT profile.
//!
//! Implemented: structured-fields parsing of `Signature-Input` /
//! `Signature` (single signature, label `sig1`), signature-base
//! construction for derived components `@method`, `@authority`,
//! `@target-uri`, `@request-target` and lower-case header fields,
//! `content-digest` requirement, created/expires window, nonce
//! presence, algorithm allowlist, HMAC-SHA-256 verification with
//! constant-time compare.
//!
//! NOT implemented, fail-closed: asymmetric algorithms (`ed25519`,
//! `ecdsa-p256-sha256`, `rsa-pss-sha512`, …) return
//! [`Error::UnsupportedAlgorithm`] — never a fake PASS. A host binary
//! injects asymmetric verification later; the canonical base built here
//! is algorithm-independent and is what gets signed.
//!
//! ROUT profile rules (stricter than RFC 9421 minimum):
//! covered components MUST include `@method`, `@authority` and
//! `content-digest`; `created` and `expires` MUST both be present with
//! lifetime <= 300s; `keyid` and `nonce` MUST be present; unknown
//! covered components or parameters reject.

use crate::hash::{ct_eq, hmac_sha256};

/// Verification/signing errors. Every variant is a rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed structured-fields input.
    Malformed(String),
    /// Required covered component / parameter missing (ROUT profile).
    Profile(String),
    /// Algorithm not in the allowlist or not implemented here.
    UnsupportedAlgorithm(String),
    /// Signature does not verify.
    BadSignature,
    /// created/expires outside the accepted window.
    Expired(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed: {m}"),
            Self::Profile(m) => write!(f, "profile: {m}"),
            Self::UnsupportedAlgorithm(a) => {
                write!(f, "unsupported algorithm (fail-closed): {a}")
            }
            Self::BadSignature => write!(f, "bad signature"),
            Self::Expired(m) => write!(f, "expired: {m}"),
        }
    }
}

/// Parsed `Signature-Input` for one signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureInput {
    /// Signature label, e.g. `sig1`.
    pub label: String,
    /// Covered component identifiers, in order, lower-case.
    pub covered: Vec<String>,
    /// `created` unix seconds.
    pub created: i64,
    /// `expires` unix seconds.
    pub expires: i64,
    /// `keyid` string.
    pub keyid: String,
    /// `alg` string (lower-case).
    pub alg: String,
    /// `nonce` string.
    pub nonce: String,
    /// Raw parameter serialization after the covered list, exactly as
    /// received, used verbatim in `@signature-params`.
    pub raw_params: String,
    /// Raw covered-list serialization, e.g. `("@method" "@authority")`.
    pub raw_covered: String,
}

/// The message parts a signature can cover.
#[derive(Clone, Debug, Default)]
pub struct Message {
    /// HTTP method, e.g. `POST` (covered as-is, must be upper-case).
    pub method: String,
    /// Authority, e.g. `id.rout.be`.
    pub authority: String,
    /// Full target URI.
    pub target_uri: String,
    /// Request target (path + query).
    pub request_target: String,
    /// Header fields, names lower-case, values already trimmed of
    /// leading/trailing optional whitespace per RFC 9421 §2.1.
    pub headers: Vec<(String, String)>,
}

impl Message {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Maximum signature lifetime in the ROUT profile (seconds).
pub const MAX_LIFETIME_SECONDS: i64 = 300;
/// Clock-skew allowance for `created` in the future (seconds).
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 60;

fn parse_quoted(s: &str) -> Result<(String, &str), Error> {
    let s = s
        .strip_prefix('"')
        .ok_or_else(|| Error::Malformed(format!("expected quoted string at {s:?}")))?;
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 1..])),
            '\\' => {
                let (_, n) = chars
                    .next()
                    .ok_or_else(|| Error::Malformed("trailing escape".into()))?;
                if n != '"' && n != '\\' {
                    return Err(Error::Malformed(format!("invalid escape \\{n}")));
                }
                out.push(n);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                return Err(Error::Malformed("control character in string".into()));
            }
            c => out.push(c),
        }
    }
    Err(Error::Malformed("unterminated quoted string".into()))
}

/// Parse `Signature-Input: sig1=("@method" ...);created=..;keyid="..";...`.
/// Exactly one signature is accepted (ROUT profile); a second label is
/// malformed here rather than silently ignored.
pub fn parse_signature_input(header: &str) -> Result<SignatureInput, Error> {
    let (label, rest) = header
        .split_once('=')
        .ok_or_else(|| Error::Malformed("missing label=".into()))?;
    let label = label.trim();
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(Error::Malformed(format!("invalid label {label:?}")));
    }
    let rest = rest.trim_start();
    if !rest.starts_with('(') {
        return Err(Error::Malformed("covered list must start with (".into()));
    }
    let close = rest
        .find(')')
        .ok_or_else(|| Error::Malformed("covered list missing )".into()))?;
    let raw_covered = &rest[..=close];
    let inner = &rest[1..close];
    let mut covered = Vec::new();
    let mut cur = inner.trim();
    while !cur.is_empty() {
        let (item, tail) = parse_quoted(cur)?;
        if item != item.to_ascii_lowercase() || item.is_empty() {
            return Err(Error::Malformed(format!(
                "covered component must be non-empty lower-case: {item:?}"
            )));
        }
        if covered.contains(&item) {
            return Err(Error::Malformed(format!(
                "duplicate covered component {item}"
            )));
        }
        covered.push(item);
        cur = tail.trim_start();
    }
    if covered.is_empty() {
        return Err(Error::Malformed("empty covered list".into()));
    }
    let raw_params = &rest[close + 1..];
    let (mut created, mut expires, mut keyid, mut alg, mut nonce) = (None, None, None, None, None);
    let mut seen: Vec<&str> = Vec::new();
    for part in raw_params.split(';').skip(1) {
        let part = part.trim();
        if part.is_empty() {
            return Err(Error::Malformed("empty parameter".into()));
        }
        let (name, value) = part
            .split_once('=')
            .ok_or_else(|| Error::Malformed(format!("parameter without =: {part:?}")))?;
        if seen.contains(&name) {
            return Err(Error::Malformed(format!("duplicate parameter {name}")));
        }
        seen.push(name);
        match name {
            "created" => {
                created = Some(
                    value
                        .parse::<i64>()
                        .map_err(|_| Error::Malformed("created not an integer".into()))?,
                );
            }
            "expires" => {
                expires = Some(
                    value
                        .parse::<i64>()
                        .map_err(|_| Error::Malformed("expires not an integer".into()))?,
                );
            }
            "keyid" => keyid = Some(parse_quoted(value)?.0),
            "alg" => alg = Some(parse_quoted(value)?.0),
            "nonce" => nonce = Some(parse_quoted(value)?.0),
            other => {
                return Err(Error::Profile(format!(
                    "unknown signature parameter {other:?} rejected (ROUT profile)"
                )));
            }
        }
    }
    Ok(SignatureInput {
        label: label.to_string(),
        covered,
        created: created.ok_or_else(|| Error::Profile("created required".into()))?,
        expires: expires.ok_or_else(|| Error::Profile("expires required".into()))?,
        keyid: keyid.ok_or_else(|| Error::Profile("keyid required".into()))?,
        alg: alg.ok_or_else(|| Error::Profile("alg required".into()))?,
        nonce: nonce.ok_or_else(|| Error::Profile("nonce required".into()))?,
        raw_params: raw_params.to_string(),
        raw_covered: raw_covered.to_string(),
    })
}

/// Parse `Signature: sig1=:base64:` and return the raw signature bytes.
pub fn parse_signature(header: &str, expect_label: &str) -> Result<Vec<u8>, Error> {
    let (label, rest) = header
        .split_once('=')
        .ok_or_else(|| Error::Malformed("missing label=".into()))?;
    if label.trim() != expect_label {
        return Err(Error::Malformed(format!(
            "signature label {:?} != Signature-Input label {expect_label:?}",
            label.trim()
        )));
    }
    let rest = rest.trim();
    let b64 = rest
        .strip_prefix(':')
        .and_then(|r| r.strip_suffix(':'))
        .ok_or_else(|| Error::Malformed("signature must be :base64: byte sequence".into()))?;
    base64_decode(b64).map_err(Error::Malformed)
}

/// Build the RFC 9421 signature base. Lines are `"component": value`,
/// final line `"@signature-params": (covered);params` verbatim.
pub fn signature_base(msg: &Message, input: &SignatureInput) -> Result<String, Error> {
    for required in ["@method", "@authority", "content-digest"] {
        if !input.covered.iter().any(|c| c == required) {
            return Err(Error::Profile(format!(
                "covered components must include {required} (ROUT profile)"
            )));
        }
    }
    let mut lines = Vec::new();
    for comp in &input.covered {
        let value = match comp.as_str() {
            "@method" => {
                if msg.method.is_empty()
                    || !msg
                        .method
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b == b'-')
                {
                    return Err(Error::Malformed("method must be upper-case token".into()));
                }
                msg.method.clone()
            }
            "@authority" => {
                if msg.authority.is_empty() || msg.authority != msg.authority.to_ascii_lowercase() {
                    return Err(Error::Malformed("authority must be lower-case".into()));
                }
                msg.authority.clone()
            }
            "@target-uri" => msg.target_uri.clone(),
            "@request-target" => msg.request_target.clone(),
            c if c.starts_with('@') => {
                return Err(Error::Profile(format!(
                    "unsupported derived component {c} (fail-closed)"
                )));
            }
            name => msg
                .header(name)
                .ok_or_else(|| Error::Malformed(format!("covered header {name} absent")))?
                .to_string(),
        };
        if value.contains('\n') || value.contains('\r') {
            return Err(Error::Malformed(format!(
                "covered component {comp} value contains CR/LF"
            )));
        }
        lines.push(format!("\"{comp}\": {value}"));
    }
    lines.push(format!(
        "\"@signature-params\": {}{}",
        input.raw_covered, input.raw_params
    ));
    Ok(lines.join("\n"))
}

/// Verify an HMAC-SHA-256 signature under the ROUT profile at time
/// `now` (unix seconds). Asymmetric algorithms fail closed.
pub fn verify_hmac(
    msg: &Message,
    signature_input_header: &str,
    signature_header: &str,
    key: &[u8],
    now: i64,
) -> Result<SignatureInput, Error> {
    let input = parse_signature_input(signature_input_header)?;
    if input.alg != "hmac-sha256" {
        return Err(Error::UnsupportedAlgorithm(input.alg.clone()));
    }
    if key.len() < 32 {
        return Err(Error::Profile("HMAC key must be at least 32 bytes".into()));
    }
    if input.expires <= input.created {
        return Err(Error::Expired("expires must be after created".into()));
    }
    if input.expires - input.created > MAX_LIFETIME_SECONDS {
        return Err(Error::Expired(format!(
            "lifetime {}s exceeds {MAX_LIFETIME_SECONDS}s",
            input.expires - input.created
        )));
    }
    if now > input.expires {
        return Err(Error::Expired(format!(
            "now {now} after expires {}",
            input.expires
        )));
    }
    if input.created > now + MAX_CLOCK_SKEW_SECONDS {
        return Err(Error::Expired(format!(
            "created {} more than {MAX_CLOCK_SKEW_SECONDS}s in the future",
            input.created
        )));
    }
    let sig = parse_signature(signature_header, &input.label)?;
    let base = signature_base(msg, &input)?;
    let expect = hmac_sha256(key, base.as_bytes());
    if !ct_eq(&sig, &expect) {
        return Err(Error::BadSignature);
    }
    Ok(input)
}

/// Sign with HMAC-SHA-256 (test vectors / symmetric service-to-service
/// profile only; user-facing signatures are asymmetric and host-side).
/// Returns (`Signature-Input`, `Signature`) header values.
#[must_use]
pub fn sign_hmac(msg: &Message, input: &SignatureInput, key: &[u8]) -> (String, String) {
    let base = signature_base(msg, input).expect("signer input must satisfy profile");
    let sig = hmac_sha256(key, base.as_bytes());
    (
        format!("{}={}{}", input.label, input.raw_covered, input.raw_params),
        format!("{}=:{}:", input.label, base64_encode(&sig)),
    )
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648 §4).
#[must_use]
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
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

/// Strict base64 decoding: canonical padding, no whitespace, no
/// URL-safe alphabet, non-zero pad bits rejected.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 4 != 0 {
        return Err("base64 length not multiple of 4".into());
    }
    let val = |c: u8| -> Result<u32, String> {
        B64.iter()
            .position(|&x| x == c)
            .map(|p| u32::try_from(p).unwrap())
            .ok_or_else(|| format!("invalid base64 character {:?}", c as char))
    };
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = (i + 1) * 4 == bytes.len();
        #[allow(clippy::naive_bytecount)] // 4-byte chunks; no bytecount dependency
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 0 && (!last || pad > 2 || chunk[4 - pad..].iter().any(|&c| c != b'=')) {
            return Err("misplaced base64 padding".into());
        }
        let mut n: u32 = 0;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { val(c)? };
        }
        if pad == 1 && n & 0xff != 0 {
            return Err("non-zero base64 pad bits".into());
        }
        if pad == 2 && n & 0xffff != 0 {
            return Err("non-zero base64 pad bits".into());
        }
        out.push(u8::try_from((n >> 16) & 0xff).unwrap());
        if pad < 2 {
            out.push(u8::try_from((n >> 8) & 0xff).unwrap());
        }
        if pad < 1 {
            out.push(u8::try_from(n & 0xff).unwrap());
        }
    }
    if base64_encode(&out) != s {
        return Err("non-canonical base64".into());
    }
    Ok(out)
}
