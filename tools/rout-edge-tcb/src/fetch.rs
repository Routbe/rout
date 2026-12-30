//! rout-fetch parser gate: the network-facing half may only
//! fetch from pinned HTTPS origins. This module is the pure
//! parser/decision layer (no sockets here): URL, redirect
//! Location and response-header gates. No userinfo, no
//! fragment, no query, no percent-encoding, no dot segments,
//! no non-443 port, host must be on the caller allowlist
//! exactly (no suffix matching, no trailing dot, lowercase).
use crate::{refuse, R};

pub const MAX_URL_LEN: usize = 1024;
pub const MAX_IMAGE_BYTES: u64 = 1 << 36;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchUrl<'a> {
    pub host: &'a str,
    pub path: &'a str,
}

pub fn parse_fetch_url<'a>(url: &'a str, allowlist: &[&str]) -> R<FetchUrl<'a>> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return refuse("fetch url length");
    }
    if !url.bytes().all(|c| (0x21..=0x7e).contains(&c)) {
        return refuse("fetch url non-printable/space");
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or(crate::Refused("fetch url must be https"))?;
    if rest.contains('@') || rest.contains('#') || rest.contains('?') || rest.contains('%') {
        return refuse("fetch url userinfo/fragment/query/percent refused");
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => return refuse("fetch url path missing"),
    };
    let host = match authority.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return refuse("fetch url port must be absent or 443"),
        None => authority,
    };
    if !valid_host_bytes(host.as_bytes()) {
        return refuse("fetch host not canonical");
    }
    if !allowlist.contains(&host) {
        return refuse("fetch host not on allowlist");
    }
    if path.len() < 2 || path.ends_with('/') || path.contains("//") || path.contains('\\') {
        return refuse("fetch path shape");
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return refuse("fetch path dot/empty segment");
        }
        if !valid_segment_bytes(seg.as_bytes()) {
            return refuse("fetch path segment charset");
        }
    }
    Ok(FetchUrl { host, path })
}

/// Redirects: only absolute https URLs passing the same gate;
/// relative/protocol-relative Locations refuse.
pub fn parse_redirect<'a>(location: &'a str, allowlist: &[&str]) -> R<FetchUrl<'a>> {
    parse_fetch_url(location, allowlist)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub content_length: u64,
}

/// Parse an HTTP/1.1 response head (status line + headers,
/// CRLF, terminated by CRLFCRLF). Only 200, exactly one
/// Content-Length within cap, Content-Type on allowlist, no
/// Transfer-Encoding (chunked refused: length must be known
/// before the body is staged), no duplicate headers we read.
pub fn parse_response_head(bytes: &[u8]) -> R<ResponseHead> {
    if bytes.len() > 16 * 1024 || !bytes.ends_with(b"\r\n\r\n") {
        return refuse("fetch response head size/terminator");
    }
    let text = core::str::from_utf8(bytes).map_err(|_| crate::Refused("fetch head not utf8"))?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let status_line = lines.next().ok_or(crate::Refused("fetch status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    if parts.next() != Some("HTTP/1.1") {
        return refuse("fetch http version");
    }
    let status: u16 = parts
        .next()
        .ok_or(crate::Refused("fetch status code"))?
        .parse()
        .map_err(|_| crate::Refused("fetch status code parse"))?;
    if status != 200 {
        return refuse("fetch status must be 200 (redirects handled explicitly)");
    }
    let mut content_length: Option<u64> = None;
    let mut content_type_ok = false;
    let mut seen_type = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(crate::Refused("fetch header shape"))?;
        let name = name.to_ascii_lowercase();
        let value = value.trim();
        if name.is_empty() || name.bytes().any(|c| !(c.is_ascii_lowercase() || c == b'-')) {
            return refuse("fetch header name");
        }
        match name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return refuse("fetch duplicate content-length");
                }
                if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
                    return refuse("fetch content-length not decimal");
                }
                let v: u64 = value
                    .parse()
                    .map_err(|_| crate::Refused("fetch content-length overflow"))?;
                if v == 0 || v > MAX_IMAGE_BYTES {
                    return refuse("fetch content-length range");
                }
                content_length = Some(v);
            }
            "content-type" => {
                if seen_type {
                    return refuse("fetch duplicate content-type");
                }
                seen_type = true;
                content_type_ok = matches!(
                    value,
                    "application/octet-stream" | "application/vnd.rout.edge-image"
                );
            }
            "transfer-encoding" => return refuse("fetch transfer-encoding refused"),
            _ => {}
        }
    }
    if !content_type_ok {
        return refuse("fetch content-type not allowlisted");
    }
    Ok(ResponseHead {
        status,
        content_length: content_length.ok_or(crate::Refused("fetch content-length missing"))?,
    })
}

/// Canonical host: lowercase LDH + dots, no leading/trailing
/// dot, no empty label. Byte-loop only (Kani-provable); the
/// full URL parser is fuzz+test covered.
pub fn valid_host_bytes(host: &[u8]) -> bool {
    if host.is_empty() || host[0] == b'.' || host[host.len() - 1] == b'.' {
        return false;
    }
    let mut prev_dot = false;
    for &c in host {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.') {
            return false;
        }
        if c == b'.' && prev_dot {
            return false;
        }
        prev_dot = c == b'.';
    }
    true
}

/// Canonical path segment charset (dot segments are refused
/// by the caller comparing the whole segment).
pub fn valid_segment_bytes(seg: &[u8]) -> bool {
    !seg.is_empty()
        && seg
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~'))
}
