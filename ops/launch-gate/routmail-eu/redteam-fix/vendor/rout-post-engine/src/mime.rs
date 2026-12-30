//! Deterministic `multipart/related` message assembly.
//!
//! Structure:
//! ```text
//! multipart/related
//! └── multipart/alternative
//!     ├── text/plain
//!     └── text/html        (cid: references only)
//! └── image/* parts        (Content-ID matching the cid: references)
//! ```
//! Boundaries derive from the edition hash, part order is sorted by CID,
//! and base64 is wrapped at 76 columns — the same edition always
//! assembles to the same bytes, which is what makes DKIM signing and
//! transparency-log verification meaningful downstream.
//!
//! Header values are validated against injection (CR/LF) and the
//! RFC 8058 unsubscribe headers are attached verbatim.

use crate::compile::CompiledEdition;
use crate::unsubscribe::UnsubscribeHeaders;

/// Message-level headers supplied by the host.
#[derive(Debug, Clone)]
pub struct MessageHeaders {
    /// `From:` value, e.g. `ROUT POST <post@routpost.eu>`.
    pub from: String,
    /// `To:` value.
    pub to: String,
    /// `Subject:` value (plain text; encoded-word if non-ASCII).
    pub subject: String,
    /// RFC 5322 `Date:` value.
    pub date_rfc5322: String,
    /// `Message-ID:` value including angle brackets.
    pub message_id: String,
    /// RFC 8058 headers.
    pub unsubscribe: UnsubscribeHeaders,
}

/// Why assembly was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MimeError {
    /// A header value contains CR/LF or other forbidden characters.
    HeaderInjection(&'static str),
    /// A required header is empty.
    EmptyHeader(&'static str),
}

fn check_header(name: &'static str, value: &str) -> Result<(), MimeError> {
    if value.trim().is_empty() {
        return Err(MimeError::EmptyHeader(name));
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t'))
    {
        return Err(MimeError::HeaderInjection(name));
    }
    Ok(())
}

/// RFC 2047 encoded-word for a subject with non-ASCII, base64 UTF-8.
/// ASCII subjects pass through unchanged.
fn encode_subject(subject: &str) -> String {
    if subject.is_ascii() {
        subject.to_string()
    } else {
        format!("=?UTF-8?B?{}?=", base64_encode(subject.as_bytes()))
    }
}

/// Standard base64 with padding.
#[must_use]
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn base64_wrapped(data: &[u8]) -> String {
    let encoded = base64_encode(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2);
    let bytes = encoded.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let end = (i + 76).min(bytes.len());
        out.push_str(&encoded[i..end]);
        out.push_str("\r\n");
        i = end;
    }
    out
}

/// Assemble the full RFC 5322 message for a compiled edition.
///
/// # Errors
/// [`MimeError`] on header injection / empty required headers.
pub fn assemble(edition: &CompiledEdition, headers: &MessageHeaders) -> Result<String, MimeError> {
    check_header("From", &headers.from)?;
    check_header("To", &headers.to)?;
    check_header("Subject", &headers.subject)?;
    check_header("Date", &headers.date_rfc5322)?;
    check_header("Message-ID", &headers.message_id)?;
    check_header("List-Unsubscribe", &headers.unsubscribe.list_unsubscribe)?;
    if !headers.message_id.starts_with('<') || !headers.message_id.ends_with('>') {
        return Err(MimeError::HeaderInjection("Message-ID"));
    }

    let boundary_seed = &edition.edition_hash_hex[..32.min(edition.edition_hash_hex.len())];
    let related_boundary = format!("rout-post-related-{boundary_seed}");
    let alt_boundary = format!("rout-post-alt-{boundary_seed}");

    let mut msg = String::new();
    msg.push_str(&format!("From: {}\r\n", headers.from.trim()));
    msg.push_str(&format!("To: {}\r\n", headers.to.trim()));
    msg.push_str(&format!(
        "Subject: {}\r\n",
        encode_subject(headers.subject.trim())
    ));
    msg.push_str(&format!("Date: {}\r\n", headers.date_rfc5322.trim()));
    msg.push_str(&format!("Message-ID: {}\r\n", headers.message_id.trim()));
    msg.push_str(&format!(
        "List-Unsubscribe: {}\r\n",
        headers.unsubscribe.list_unsubscribe
    ));
    msg.push_str(&format!(
        "List-Unsubscribe-Post: {}\r\n",
        headers.unsubscribe.list_unsubscribe_post
    ));
    msg.push_str(&format!(
        "X-ROUT-Edition-Hash: {}\r\n",
        edition.edition_hash_hex
    ));
    msg.push_str("MIME-Version: 1.0\r\n");
    msg.push_str(&format!(
        "Content-Type: multipart/related; boundary=\"{related_boundary}\"\r\n"
    ));
    msg.push_str("\r\n");
    msg.push_str("This is a multi-part message in MIME format.\r\n");

    // multipart/alternative
    msg.push_str(&format!("--{related_boundary}\r\n"));
    msg.push_str(&format!(
        "Content-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\r\n"
    ));
    msg.push_str(&format!("--{alt_boundary}\r\n"));
    msg.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    msg.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    msg.push_str(&base64_wrapped(edition.text.as_bytes()));
    msg.push_str(&format!("--{alt_boundary}\r\n"));
    msg.push_str("Content-Type: text/html; charset=utf-8\r\n");
    msg.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    msg.push_str(&base64_wrapped(edition.html.as_bytes()));
    msg.push_str(&format!("--{alt_boundary}--\r\n"));

    // CID image parts, sorted by CID (compile() already sorts).
    for part in &edition.parts {
        msg.push_str(&format!("--{related_boundary}\r\n"));
        msg.push_str(&format!("Content-Type: {}\r\n", part.content_type));
        msg.push_str("Content-Transfer-Encoding: base64\r\n");
        msg.push_str(&format!("Content-ID: <{}>\r\n", part.cid));
        msg.push_str("Content-Disposition: inline\r\n\r\n");
        msg.push_str(&base64_wrapped(&part.bytes));
    }
    msg.push_str(&format!("--{related_boundary}--\r\n"));
    Ok(msg)
}
