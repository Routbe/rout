//! Browser-armour middleware reference implementation (framework-free).
//!
//! Input is a plain header list so any stack can adapt it; every check is
//! fail-closed and duplicate headers are rejected rather than merged —
//! duplicate-cookie / duplicate-header smuggling is the classic way a
//! compromised or confused frontend tier splits what the browser sees from
//! what the server authorizes.

use sha2::{Digest, Sha256};

pub type Header = (String, String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmourError {
    DuplicateHeader(String),
    DuplicateCookie(String),
    MissingHeader(&'static str),
    BadHeaderValue(&'static str),
    MutationNotSameOrigin,
    HostCookieViolation(String),
    ManifestInvalid(&'static str),
    ManifestDigestMismatch,
}

impl core::fmt::Display for ArmourError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ArmourError {}

fn values<'a>(headers: &'a [Header], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Exactly zero or one occurrence; duplicates are an error, never "first wins".
fn single<'a>(headers: &'a [Header], name: &'static str) -> Result<Option<&'a str>, ArmourError> {
    let v = values(headers, name);
    match v.len() {
        0 => Ok(None),
        1 => Ok(Some(v[0].trim())),
        _ => Err(ArmourError::DuplicateHeader(name.to_string())),
    }
}

fn is_mutation(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

/// Parse a Cookie header value into (name, value) pairs, rejecting
/// duplicate names and malformed pairs.
pub fn parse_cookies(value: &str) -> Result<Vec<(String, String)>, ArmourError> {
    let mut out: Vec<(String, String)> = Vec::new();
    if value.trim().is_empty() {
        return Ok(out);
    }
    for pair in value.split(';') {
        let pair = pair.trim();
        let (name, val) = pair
            .split_once('=')
            .ok_or(ArmourError::BadHeaderValue("cookie"))?;
        let name = name.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'=' | b';' | b',' | b'"'))
        {
            return Err(ArmourError::BadHeaderValue("cookie"));
        }
        if out.iter().any(|(n, _)| n == name) {
            return Err(ArmourError::DuplicateCookie(name.to_string()));
        }
        out.push((name.to_string(), val.trim().to_string()));
    }
    Ok(out)
}

/// Request-side armour. `session_cookie` is the name the session cookie
/// MUST have (must itself carry the `__Host-` prefix).
pub fn check_request(
    method: &str,
    headers: &[Header],
    session_cookie: &str,
) -> Result<Vec<(String, String)>, ArmourError> {
    if !session_cookie.starts_with("__Host-") {
        return Err(ArmourError::HostCookieViolation(session_cookie.to_string()));
    }
    // Sec-Fetch-Site: mutations are same-origin only; missing header on a
    // mutation is a rejection (fail-closed), not a pass. Safe methods may
    // carry any known value; unknown values are rejected everywhere.
    let sfs = single(headers, "sec-fetch-site")?;
    match sfs {
        Some(v @ ("same-origin" | "same-site" | "cross-site" | "none")) => {
            if is_mutation(method) && v != "same-origin" {
                return Err(ArmourError::MutationNotSameOrigin);
            }
        }
        Some(_) => return Err(ArmourError::BadHeaderValue("sec-fetch-site")),
        None => {
            if is_mutation(method) {
                return Err(ArmourError::MissingHeader("sec-fetch-site"));
            }
        }
    }
    // Exactly one Cookie header; duplicates inside it are rejected too.
    let cookies = match single(headers, "cookie")? {
        Some(v) => parse_cookies(v)?,
        None => Vec::new(),
    };
    // A session cookie under any non-__Host- name is a shadowing attempt.
    for (name, _) in &cookies {
        let lower = name.to_ascii_lowercase();
        if lower.contains("session") && name != session_cookie {
            return Err(ArmourError::HostCookieViolation(name.clone()));
        }
    }
    Ok(cookies)
}

/// Validate one Set-Cookie value against __Host-/__Secure- prefix rules.
/// `__Host-` requires Secure, Path=/ and no Domain attribute.
pub fn check_set_cookie(value: &str) -> Result<String, ArmourError> {
    let mut parts = value.split(';').map(str::trim);
    let first = parts.next().unwrap_or("");
    let (name, _) = first
        .split_once('=')
        .ok_or(ArmourError::BadHeaderValue("set-cookie"))?;
    let name = name.trim().to_string();
    let attrs: Vec<String> = parts.map(|p| p.to_ascii_lowercase()).collect();
    let has = |a: &str| attrs.iter().any(|x| x == a);
    let attr_val = |a: &str| {
        attrs
            .iter()
            .find_map(|x| x.strip_prefix(a).and_then(|r| r.strip_prefix('=')))
            .map(str::to_string)
    };
    if name.starts_with("__Host-")
        && (!has("secure")
            || attr_val("path").as_deref() != Some("/")
            || attr_val("domain").is_some())
    {
        return Err(ArmourError::HostCookieViolation(name));
    }
    if name.starts_with("__Secure-") && !has("secure") {
        return Err(ArmourError::HostCookieViolation(name));
    }
    Ok(name)
}

/// The exact response armour headers this middleware emits/requires.
pub fn armour_response_headers() -> Vec<Header> {
    [
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-embedder-policy", "require-corp"),
        ("cross-origin-resource-policy", "same-origin"),
        ("origin-agent-cluster", "?1"),
    ]
    .iter()
    .map(|(n, v)| (n.to_string(), v.to_string()))
    .collect()
}

/// Response-side armour: exact COOP/COEP/CORP/Origin-Agent-Cluster values,
/// no duplicates, and every Set-Cookie prefix-valid with no duplicate names.
pub fn check_response(headers: &[Header]) -> Result<(), ArmourError> {
    for (name, expected) in armour_response_headers() {
        // Leak-free &'static str names for error reporting.
        let static_name: &'static str = match name.as_str() {
            "cross-origin-opener-policy" => "cross-origin-opener-policy",
            "cross-origin-embedder-policy" => "cross-origin-embedder-policy",
            "cross-origin-resource-policy" => "cross-origin-resource-policy",
            _ => "origin-agent-cluster",
        };
        match single(headers, static_name)? {
            Some(v) if v == expected => {}
            Some(_) => return Err(ArmourError::BadHeaderValue(static_name)),
            None => return Err(ArmourError::MissingHeader(static_name)),
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for v in values(headers, "set-cookie") {
        let name = check_set_cookie(v)?;
        if seen.contains(&name) {
            return Err(ArmourError::DuplicateCookie(name));
        }
        seen.push(name);
    }
    Ok(())
}

/// Frontend transparency manifest: (path, sha256-hex of file) entries.
/// Canonical form sorts by path; duplicate paths and traversal-shaped
/// paths are invalid. Digest = SHA-256 over `path \0 hex \n` lines with a
/// domain separator, compared against a pinned digest (e.g. from the
/// signed policy / release) so a compromised frontend cannot silently
/// swap assets.
pub fn manifest_digest(entries: &[(String, String)]) -> Result<[u8; 32], ArmourError> {
    let mut sorted: Vec<&(String, String)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    h.update(b"ROUT-FRONTEND-MANIFEST-V1\0");
    let mut prev: Option<&str> = None;
    for (path, hex) in sorted {
        if path.is_empty()
            || path.starts_with('/')
            || path.contains("..")
            || path.contains('\\')
            || !path.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ArmourError::ManifestInvalid("path"));
        }
        if prev == Some(path.as_str()) {
            return Err(ArmourError::ManifestInvalid("duplicate path"));
        }
        prev = Some(path.as_str());
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(ArmourError::ManifestInvalid("digest hex"));
        }
        h.update(path.as_bytes());
        h.update([0u8]);
        h.update(hex.as_bytes());
        h.update(b"\n");
    }
    Ok(h.finalize().into())
}

pub fn check_manifest(
    entries: &[(String, String)],
    pinned_digest: &[u8; 32],
) -> Result<(), ArmourError> {
    let digest = manifest_digest(entries)?;
    // Constant-time-ish comparison (no early exit on mismatch position).
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= digest[i] ^ pinned_digest[i];
    }
    if diff != 0 {
        return Err(ArmourError::ManifestDigestMismatch);
    }
    Ok(())
}
