//! Server-rendered HTML templates for the rout-id ceremonies.
//!
//! Honest constraint, stated plainly: "zero-JS identity" is not
//! achievable for these ceremonies. WebAuthn, FedCM and Digital
//! Credentials are JavaScript APIs; no form post or link can invoke
//! them. The achievable floor, and what this module implements, is
//! minimal-JS: server-rendered HTML, one small first-party inline
//! module script per ceremony (assets/*.js, syntax-checked in CI),
//! no framework, no third-party code, no inline event handlers, and
//! a strict CSP that allows exactly that one nonce'd script.
//! Everything that can work without JS does: the page, the
//! explanation and the fallback route are plain HTML, and
//! `<noscript>` says what cannot happen instead of pretending.
//!
//! All interpolated values are HTML-escaped. The CSP never contains
//! `unsafe-inline` or `unsafe-eval` (there is no style element
//! either, so no style exception is needed).

use crate::{AdminEnvelope, AuthError, RP_ID};

pub const WEBAUTHN_JS: &str = include_str!("../assets/webauthn.js");
pub const FEDCM_JS: &str = include_str!("../assets/fedcm.js");
pub const DIGITAL_CREDENTIALS_JS: &str = include_str!("../assets/digital-credentials.js");
pub const ADMIN_CONFIRM_JS: &str = include_str!("../assets/admin-confirm.js");

pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn validate_nonce(nonce: &str) -> Result<(), AuthError> {
    if nonce.len() < 16
        || nonce.len() > 64
        || !nonce.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'+'
                || b == b'/'
                || b == b'='
                || b == b'-'
                || b == b'_'
        })
    {
        return Err(AuthError::InvalidProof);
    }
    Ok(())
}

/// Strict CSP for ceremony pages: nothing loads by default, the one
/// inline module script is allowed by nonce, forms/connections stay
/// same-origin, framing is denied.
pub fn content_security_policy(nonce: &str) -> Result<String, AuthError> {
    validate_nonce(nonce)?;
    Ok(format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ))
}

fn page(
    title: &str,
    heading: &str,
    body_html: &str,
    script: &str,
    nonce: &str,
) -> Result<String, AuthError> {
    validate_nonce(nonce)?;
    // The script assets are compile-time constants; a literal
    // closing tag inside one would break out of the element, so
    // refuse to render rather than ship a broken page. CI also
    // greps the assets for this.
    if script.contains("</script") {
        return Err(AuthError::Disabled);
    }
    Ok(format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n</head>\n<body>\n<main>\n<h1>{heading}</h1>\n{body_html}\n\
         <p data-rout-id-status role=\"status\"></p>\n\
         <noscript><p>This ceremony needs JavaScript because the browser \
         credential APIs are JavaScript-only. Nothing has been submitted. \
         Use the email-code route, which works without JavaScript.</p></noscript>\n\
         </main>\n<script type=\"module\" nonce=\"{nonce}\">\n{script}\n</script>\n\
         </body>\n</html>\n",
        title = escape_html(title),
        heading = escape_html(heading),
        nonce = escape_html(nonce),
    ))
}

fn ceremony_body(ceremony_id: &str, challenge_b64url: &str, button_label: &str) -> String {
    format!(
        "<div data-rout-id-ceremony data-ceremony-id=\"{ceremony_id}\" \
         data-challenge=\"{challenge}\" data-rp-id=\"{rp_id}\">\n\
         <button type=\"button\" data-rout-id-start>{button}</button>\n</div>",
        ceremony_id = escape_html(ceremony_id),
        challenge = escape_html(challenge_b64url),
        rp_id = RP_ID,
        button = escape_html(button_label),
    )
}

pub fn render_webauthn_login(
    ceremony_id: &str,
    challenge_b64url: &str,
    nonce: &str,
) -> Result<String, AuthError> {
    page(
        "Sign in with a passkey",
        "Sign in with a passkey",
        &ceremony_body(ceremony_id, challenge_b64url, "Use passkey"),
        WEBAUTHN_JS,
        nonce,
    )
}

pub fn render_fedcm_login(
    ceremony_id: &str,
    challenge_b64url: &str,
    nonce: &str,
) -> Result<String, AuthError> {
    page(
        "Sign in",
        "Sign in",
        &ceremony_body(ceremony_id, challenge_b64url, "Continue"),
        FEDCM_JS,
        nonce,
    )
}

pub fn render_digital_credentials(
    ceremony_id: &str,
    challenge_b64url: &str,
    nonce: &str,
) -> Result<String, AuthError> {
    page(
        "Verify with a digital credential",
        "Verify with a digital credential",
        &ceremony_body(ceremony_id, challenge_b64url, "Present credential"),
        DIGITAL_CREDENTIALS_JS,
        nonce,
    )
}

/// Admin confirmation page: the canonical text, target and target
/// state version are rendered server-side from the envelope, so
/// what the admin reads is exactly what the signature covers
/// (SHA-256 of the encoded envelope, passed as the WebAuthn
/// challenge). Rendering an invalid/expired envelope is refused.
pub fn render_admin_confirmation(
    envelope: &AdminEnvelope,
    envelope_id: &str,
    digest_b64url: &str,
    now_unix: i64,
    nonce: &str,
) -> Result<String, AuthError> {
    envelope.validate(now_unix)?;
    let body = format!(
        "<p>You are about to confirm:</p>\n\
         <p><strong>{canonical}</strong></p>\n\
         <dl>\n<dt>Target</dt><dd>{target}</dd>\n\
         <dt>Target state version</dt><dd>{version}</dd>\n\
         <dt>Key</dt><dd>{key}</dd>\n\
         <dt>Expires at (unix)</dt><dd>{expires}</dd>\n</dl>\n\
         <div data-rout-id-admin data-envelope-id=\"{envelope_id}\" \
         data-digest=\"{digest}\" data-rp-id=\"{rp_id}\">\n\
         <button type=\"button\" data-rout-id-start>Sign with hardware key</button>\n</div>\n\
         <p>A signed-in session alone cannot confirm this action.</p>",
        canonical = escape_html(&envelope.canonical_text),
        target = escape_html(&envelope.target_id),
        version = envelope.target_state_version,
        key = escape_html(&envelope.key_id),
        expires = envelope.expires_at_unix,
        envelope_id = escape_html(envelope_id),
        digest = escape_html(digest_b64url),
        rp_id = RP_ID,
    );
    page(
        "Confirm admin action",
        "Confirm admin action",
        &body,
        ADMIN_CONFIRM_JS,
        nonce,
    )
}
