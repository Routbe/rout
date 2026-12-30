//! Sandbox-origin validation for POST web archives.
//!
//! Published editions are archived on the web so anyone can verify them
//! against the transparency log. That archive is *user-influenced
//! content* (author HTML, even compiled) and therefore lives on a
//! dedicated sandbox origin: exactly `https://routpost.eu`.
//!
//! Every subdomain of `routpost.eu` is rejected for archive serving —
//! `app.`, `mail.`, `www.`, anything — because:
//!
//! - cookies set on a parent or sibling can be tossed across subdomains,
//! - a future service on some subdomain must never inherit archive trust
//!   or vice versa,
//! - the archive origin must be one exact, auditable string, not a
//!   pattern an attacker can register around.
//!
//! The application origin (`https://app.routpost.eu`, OIDC + PKCE + `DPoP`)
//! is a different trust zone and is validated separately; it is *not* a
//! valid sandbox origin.

use crate::url::{parse, UrlError};

/// The one and only POST sandbox/archive origin.
pub const SANDBOX_ORIGIN: &str = "https://routpost.eu";
/// The POST application origin (separate trust zone, not a sandbox).
pub const APP_ORIGIN: &str = "https://app.routpost.eu";

/// Why an origin was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginError {
    /// Not parseable as a strict URL.
    Malformed(UrlError),
    /// Scheme is not https.
    NotHttps,
    /// Host is a subdomain of routpost.eu (rejected for sandbox use).
    SubdomainRejected,
    /// Host is not routpost.eu at all.
    WrongHost,
    /// Non-default port present.
    UnexpectedPort,
    /// Origin string carries a path/query/fragment (not a bare origin).
    NotBareOrigin,
}

/// Validate that `origin` is exactly the sandbox origin
/// `https://routpost.eu` (an explicit `:443` is accepted and normalized
/// away; a single trailing `/` path is accepted as the same origin).
///
/// # Errors
/// [`OriginError`] naming the exact rejection reason.
pub fn validate_sandbox_origin(origin: &str) -> Result<(), OriginError> {
    let url = parse(origin.trim()).map_err(OriginError::Malformed)?;
    if url.scheme != "https" {
        return Err(OriginError::NotHttps);
    }
    if url.host == "routpost.eu" {
        // exact apex: fall through
    } else if url.host.ends_with(".routpost.eu") {
        return Err(OriginError::SubdomainRejected);
    } else {
        return Err(OriginError::WrongHost);
    }
    if let Some(port) = url.port {
        if port != 443 {
            return Err(OriginError::UnexpectedPort);
        }
    }
    if (url.path != "/" && !url.path.is_empty()) || url.query.is_some() || url.fragment.is_some() {
        return Err(OriginError::NotBareOrigin);
    }
    Ok(())
}

/// Boolean form of [`validate_sandbox_origin`].
#[must_use]
pub fn is_sandbox_origin(origin: &str) -> bool {
    validate_sandbox_origin(origin).is_ok()
}

/// Validate an archive *URL* (origin + path): must be on the sandbox
/// origin, https, no credentials, no fragment trickery. Query strings
/// are rejected — archive URLs are content-addressed by edition hash in
/// the path, and a query would be a tracking/fingerprinting vector.
#[must_use]
pub fn is_sandbox_archive_url(url_str: &str) -> bool {
    let Ok(url) = parse(url_str.trim()) else {
        return false;
    };
    url.scheme == "https"
        && url.host == "routpost.eu"
        && url.port.is_none_or(|p| p == 443)
        && url.query.is_none()
        && url.fragment.is_none()
        && !url.path.contains("..")
}

/// Validate the application origin (exact `https://app.routpost.eu`).
/// Kept separate so the two trust zones can never be confused by a
/// shared "is routpost" check.
#[must_use]
pub fn is_app_origin(origin: &str) -> bool {
    let Ok(url) = parse(origin.trim()) else {
        return false;
    };
    url.scheme == "https"
        && url.host == "app.routpost.eu"
        && url.port.is_none_or(|p| p == 443)
        && (url.path == "/" || url.path.is_empty())
        && url.query.is_none()
        && url.fragment.is_none()
}
