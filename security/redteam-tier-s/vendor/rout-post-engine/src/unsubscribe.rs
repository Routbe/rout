//! RFC 8058 one-click unsubscribe: header generation and strict validation.
//!
//! RFC 8058 requires `List-Unsubscribe` with an HTTPS URI (optionally also
//! a `mailto:`) and `List-Unsubscribe-Post: List-Unsubscribe=One-Click`.
//! The mailbox provider then POSTs `List-Unsubscribe=One-Click` as
//! `application/x-www-form-urlencoded`. Validation here is exact: a
//! request that deviates in method, content type, or body is not a
//! one-click unsubscribe and must not mutate consent state (this is what
//! stops link-scanners and prefetchers from unsubscribing people, and
//! stops attackers from forging unsubscribes with extra parameters).

use crate::url::{parse, UrlError};

/// Why an RFC 8058 header set or request was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsubscribeError {
    /// `List-Unsubscribe` header missing/empty.
    MissingHeader,
    /// No HTTPS URI in `List-Unsubscribe` (RFC 8058 requires one).
    NoHttpsUri,
    /// A URI in the header is malformed or not https/mailto.
    BadUri,
    /// `List-Unsubscribe-Post` missing or not exactly the RFC value.
    BadPostHeader,
    /// Request method is not POST.
    BadMethod,
    /// Content-Type is not `application/x-www-form-urlencoded`.
    BadContentType,
    /// Body is not exactly `List-Unsubscribe=One-Click`.
    BadBody,
    /// URL parse failure (detail).
    Url(UrlError),
}

impl From<UrlError> for UnsubscribeError {
    fn from(e: UrlError) -> Self {
        Self::Url(e)
    }
}

/// The two headers to attach to every edition message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsubscribeHeaders {
    /// `List-Unsubscribe` header value, e.g.
    /// `<https://routpost.eu/unsubscribe/TOKEN>, <mailto:unsubscribe@routpost.eu?subject=unsubscribe>`
    pub list_unsubscribe: String,
    /// `List-Unsubscribe-Post` header value (constant per RFC 8058).
    pub list_unsubscribe_post: &'static str,
}

/// Build RFC 8058 headers. The HTTPS URI must be absolute https with no
/// credentials and no fragment (fragments are never sent to the server;
/// a token in a fragment would silently break one-click).
///
/// # Errors
/// [`UnsubscribeError`] if either URI is unacceptable.
pub fn build_headers(
    https_uri: &str,
    mailto_uri: Option<&str>,
) -> Result<UnsubscribeHeaders, UnsubscribeError> {
    let url = parse(https_uri)?;
    if url.scheme != "https" || url.host.is_empty() || url.fragment.is_some() {
        return Err(UnsubscribeError::BadUri);
    }
    let mut value = format!("<{}>", url.serialize());
    if let Some(mailto) = mailto_uri {
        let m = parse(mailto)?;
        if m.scheme != "mailto" || !m.path.contains('@') {
            return Err(UnsubscribeError::BadUri);
        }
        value.push_str(", <");
        value.push_str(&m.serialize());
        value.push('>');
    }
    Ok(UnsubscribeHeaders {
        list_unsubscribe: value,
        list_unsubscribe_post: "List-Unsubscribe=One-Click",
    })
}

/// Extract the URIs from a `List-Unsubscribe` header value (`<uri>, <uri>`).
fn header_uris(value: &str) -> Vec<String> {
    let mut uris = Vec::new();
    let mut rest = value;
    while let Some(open) = rest.find('<') {
        let tail = &rest[open + 1..];
        let Some(close) = tail.find('>') else {
            break;
        };
        uris.push(tail[..close].trim().to_string());
        rest = &tail[close + 1..];
    }
    uris
}

/// Validate an incoming message's unsubscribe headers (used for our own
/// outbound QA and for auditing third-party mail). Returns the HTTPS
/// one-click URI.
///
/// # Errors
/// [`UnsubscribeError`] on any deviation from RFC 8058.
pub fn validate_headers(
    list_unsubscribe: Option<&str>,
    list_unsubscribe_post: Option<&str>,
) -> Result<String, UnsubscribeError> {
    let header = list_unsubscribe.ok_or(UnsubscribeError::MissingHeader)?;
    if header.trim().is_empty() || header.len() > 2048 {
        return Err(UnsubscribeError::MissingHeader);
    }
    match list_unsubscribe_post {
        Some(v) if v.trim() == "List-Unsubscribe=One-Click" => {}
        _ => return Err(UnsubscribeError::BadPostHeader),
    }
    let uris = header_uris(header);
    if uris.is_empty() {
        return Err(UnsubscribeError::BadUri);
    }
    let mut https_uri: Option<String> = None;
    for uri in &uris {
        let url = parse(uri).map_err(|_| UnsubscribeError::BadUri)?;
        match url.scheme.as_str() {
            "https" => {
                if url.host.is_empty() || url.fragment.is_some() {
                    return Err(UnsubscribeError::BadUri);
                }
                https_uri = Some(url.serialize());
            }
            "mailto" => {
                if !url.path.contains('@') {
                    return Err(UnsubscribeError::BadUri);
                }
            }
            _ => return Err(UnsubscribeError::BadUri),
        }
    }
    https_uri.ok_or(UnsubscribeError::NoHttpsUri)
}

/// Validate an incoming one-click POST request exactly as RFC 8058
/// specifies. Only a request passing this may mutate consent state.
///
/// # Errors
/// [`UnsubscribeError`] on any deviation.
pub fn validate_one_click_request(
    method: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(), UnsubscribeError> {
    if method != "POST" {
        return Err(UnsubscribeError::BadMethod);
    }
    let ct = content_type.ok_or(UnsubscribeError::BadContentType)?;
    // Allow a charset parameter, nothing else.
    let ct_main = ct.split(';').next().unwrap_or("").trim();
    if !ct_main.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return Err(UnsubscribeError::BadContentType);
    }
    if body != b"List-Unsubscribe=One-Click" {
        return Err(UnsubscribeError::BadBody);
    }
    Ok(())
}
