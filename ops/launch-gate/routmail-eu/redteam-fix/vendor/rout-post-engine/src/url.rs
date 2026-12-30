//! Minimal, strict URL handling for the anti-tracking compiler.
//!
//! This is deliberately *not* a WHATWG URL parser. It accepts a narrow,
//! auditable subset and rejects everything ambiguous: controls, spaces,
//! backslashes, credentials in authority, percent-encoded hosts, trailing
//! dots, underscores in hosts, non-ASCII hosts (callers must supply
//! punycode). Anything rejected here is dropped by the compiler, never
//! "repaired" into a different destination.

/// A parsed absolute URL in the accepted subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// Lowercase scheme (`https`, `http`, `mailto`, ...).
    pub scheme: String,
    /// Lowercase host for hierarchical URLs; empty for `mailto:` etc.
    pub host: String,
    /// Explicit port, if present.
    pub port: Option<u16>,
    /// Path, always starting with `/` for hierarchical URLs.
    pub path: String,
    /// Raw query string without `?`, if present.
    pub query: Option<String>,
    /// Fragment without `#`, if present.
    pub fragment: Option<String>,
}

impl Url {
    /// Canonical serialization: lowercase scheme/host, default ports elided.
    #[must_use]
    pub fn serialize(&self) -> String {
        let mut s = String::new();
        s.push_str(&self.scheme);
        s.push(':');
        if self.host.is_empty() {
            s.push_str(&self.path);
        } else {
            s.push_str("//");
            s.push_str(&self.host);
            if let Some(port) = self.port {
                let is_default = (self.scheme == "https" && port == 443)
                    || (self.scheme == "http" && port == 80);
                if !is_default {
                    s.push(':');
                    s.push_str(&port.to_string());
                }
            }
            s.push_str(&self.path);
        }
        if let Some(q) = &self.query {
            if !q.is_empty() {
                s.push('?');
                s.push_str(q);
            }
        }
        if let Some(f) = &self.fragment {
            if !f.is_empty() {
                s.push('#');
                s.push_str(f);
            }
        }
        s
    }

    /// Origin serialization `scheme://host[:port]`.
    #[must_use]
    pub fn origin(&self) -> String {
        let mut s = format!("{}://{}", self.scheme, self.host);
        if let Some(port) = self.port {
            let is_default =
                (self.scheme == "https" && port == 443) || (self.scheme == "http" && port == 80);
            if !is_default {
                s.push(':');
                s.push_str(&port.to_string());
            }
        }
        s
    }
}

/// Why a URL was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    /// Empty or whitespace/control/backslash present.
    ForbiddenCharacter,
    /// No `scheme:` prefix, or scheme has invalid characters.
    BadScheme,
    /// Hierarchical URL without a valid host.
    BadHost,
    /// Credentials (`user@host`) in the authority.
    CredentialsInAuthority,
    /// Port is non-numeric, zero, or out of range.
    BadPort,
    /// URL exceeds the length bound.
    TooLong,
}

/// Hard bound for any URL the engine will emit.
pub const MAX_URL_BYTES: usize = 4096;

/// Parse the accepted URL subset. See module docs for the rejection list.
///
/// # Errors
/// Returns [`UrlError`] for anything outside the subset.
pub fn parse(input: &str) -> Result<Url, UrlError> {
    if input.len() > MAX_URL_BYTES {
        return Err(UrlError::TooLong);
    }
    if input.is_empty()
        || input
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'"' || b == b'<' || b == b'>')
    {
        return Err(UrlError::ForbiddenCharacter);
    }
    let colon = input.find(':').ok_or(UrlError::BadScheme)?;
    let scheme_raw = &input[..colon];
    if scheme_raw.is_empty()
        || !scheme_raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        || !scheme_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return Err(UrlError::BadScheme);
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let rest = &input[colon + 1..];

    if let Some(after_slashes) = rest.strip_prefix("//") {
        // authority = up to first '/', '?' or '#'
        let auth_end = after_slashes
            .find(['/', '?', '#'])
            .unwrap_or(after_slashes.len());
        let authority = &after_slashes[..auth_end];
        let tail = &after_slashes[auth_end..];
        if authority.contains('@') {
            return Err(UrlError::CredentialsInAuthority);
        }
        let (host_raw, port) = parse_authority(authority)?;
        let host = validate_host(host_raw)?;
        let (path, query, fragment) = split_tail(tail, true);
        Ok(Url {
            scheme,
            host,
            port,
            path,
            query,
            fragment,
        })
    } else {
        // Opaque form (mailto:, tel:, cid:). Path holds the opaque part.
        let (path, query, fragment) = split_tail(rest, false);
        if path.is_empty() {
            return Err(UrlError::BadScheme);
        }
        Ok(Url {
            scheme,
            host: String::new(),
            port: None,
            path,
            query,
            fragment,
        })
    }
}

fn parse_authority(authority: &str) -> Result<(&str, Option<u16>), UrlError> {
    if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal.
        let close = stripped.find(']').ok_or(UrlError::BadHost)?;
        let host = &authority[..close + 2];
        let after = &authority[close + 2..];
        if after.is_empty() {
            return Ok((host, None));
        }
        let port_str = after.strip_prefix(':').ok_or(UrlError::BadPort)?;
        return Ok((host, Some(parse_port(port_str)?)));
    }
    match authority.rfind(':') {
        Some(idx) => Ok((&authority[..idx], Some(parse_port(&authority[idx + 1..])?))),
        None => Ok((authority, None)),
    }
}

fn parse_port(s: &str) -> Result<u16, UrlError> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlError::BadPort);
    }
    // Reject leading zeros ("0443") — ambiguous in some parsers.
    if s.len() > 1 && s.starts_with('0') {
        return Err(UrlError::BadPort);
    }
    let port: u32 = s.parse().map_err(|_| UrlError::BadPort)?;
    if port == 0 || port > 65535 {
        return Err(UrlError::BadPort);
    }
    u16::try_from(port).map_err(|_| UrlError::BadPort)
}

fn validate_host(host_raw: &str) -> Result<String, UrlError> {
    if host_raw.is_empty() || host_raw.len() > 253 {
        return Err(UrlError::BadHost);
    }
    if host_raw.starts_with('[') {
        // IPv6 literal: hex digits, colons, dots (v4 tail), zone ids rejected.
        let inner = host_raw
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .ok_or(UrlError::BadHost)?;
        if inner.is_empty()
            || !inner.contains(':')
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(UrlError::BadHost);
        }
        return Ok(host_raw.to_ascii_lowercase());
    }
    if host_raw.ends_with('.') || host_raw.starts_with('.') || host_raw.contains("..") {
        return Err(UrlError::BadHost);
    }
    for label in host_raw.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(UrlError::BadHost);
        }
    }
    Ok(host_raw.to_ascii_lowercase())
}

fn split_tail(tail: &str, hierarchical: bool) -> (String, Option<String>, Option<String>) {
    let (before_frag, fragment) = match tail.find('#') {
        Some(i) => (&tail[..i], Some(tail[i + 1..].to_string())),
        None => (tail, None),
    };
    let (path_raw, query) = match before_frag.find('?') {
        Some(i) => (&before_frag[..i], Some(before_frag[i + 1..].to_string())),
        None => (before_frag, None),
    };
    let path = if hierarchical && path_raw.is_empty() {
        "/".to_string()
    } else {
        path_raw.to_string()
    };
    (path, query, fragment)
}

/// Percent-decode a query component (`+` is *not* special here; redirect
/// wrappers encode spaces as `%20` when they matter, and treating `+` as a
/// space inside an embedded URL would corrupt it).
#[must_use]
pub fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Query parameters as raw (name, value) pairs, preserving order.
#[must_use]
pub fn query_pairs(query: &str) -> Vec<(&str, &str)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.find('=') {
            Some(i) => (&p[..i], &p[i + 1..]),
            None => (p, ""),
        })
        .collect()
}

/// Tracking query parameters stripped from every emitted link.
/// Prefix rules (`utm_`, `pk_`, `mtm_`) are handled separately.
const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "_hsenc",
    "_hsmi",
    "hsctatracking",
    "vero_id",
    "vero_conv",
    "spm",
    "scm",
    "yclid",
    "ymclid",
    "rb_clickid",
    "s_cid",
    "oly_anon_id",
    "oly_enc_id",
    "__s",
    "wickedid",
    "ml_subscriber",
    "ml_subscriber_hash",
    "ck_subscriber_id",
    "ck_subscriber",
    "trk",
    "trkCampaign",
    "trk_contact",
    "trk_msg",
    "trk_module",
    "trk_sid",
    "gdfms",
    "gdftrk",
    "gdffi",
    "hsa_acc",
    "hsa_ad",
    "hsa_cam",
    "hsa_grp",
    "hsa_kw",
    "hsa_la",
    "hsa_mt",
    "hsa_net",
    "hsa_ol",
    "hsa_src",
    "hsa_tgt",
    "hsa_ver",
    "mkt_tok",
    "elqTrackId",
    "elqTrack",
    "icid",
    "ncid",
    "sr_share",
    "ref_src",
    "ref_url",
    "twclid",
    "li_fat_id",
    "ttclid",
    "epik",
    "rdt_cid",
    "srsltid",
    "gad_source",
    "gad_campaignid",
];

fn is_tracking_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utm_")
        || lower.starts_with("pk_")
        || lower.starts_with("mtm_")
        || TRACKING_PARAMS.iter().any(|p| p.eq_ignore_ascii_case(name))
}

/// Hosts whose whole purpose is redirect wrapping (click tracking /
/// link shim). A URL on one of these hosts with an embedded destination
/// parameter is unwrapped to the destination.
const WRAPPER_HOSTS: &[&str] = &[
    "l.facebook.com",
    "lm.facebook.com",
    "l.instagram.com",
    "www.google.com",
    "google.com",
    "outlook.office.com",
    "nam01.safelinks.protection.outlook.com",
    "eur01.safelinks.protection.outlook.com",
    "eur02.safelinks.protection.outlook.com",
    "nam02.safelinks.protection.outlook.com",
    "gcc02.safelinks.protection.outlook.com",
    "click.mailchimp.com",
    "mailchi.mp",
    "t.co",
    "lnkd.in",
    "r.mailjet.com",
    "clicks.mlsend.com",
    "u.cts.vresp.com",
    "mandrillapp.com",
    "sendgrid.net",
    "u.sendgrid.net",
    "links.srvcs.tms.microsoft.com",
    "track.hubspot.com",
    "hs-cta-redirect.hubspot.com",
    "email.mg.substack.com",
    "click.convertkit-mail.com",
    "click.convertkit-mail2.com",
    "e.customeriomail.com",
    "trk.klclick.com",
    "ctrk.klclick.com",
    "r.srvtrck.com",
    "go.pardot.com",
    "click.e.usa.experian.com",
];

/// Parameter names that commonly carry the real destination inside a
/// redirect wrapper.
const WRAPPER_PARAMS: &[&str] = &[
    "u",
    "url",
    "q",
    "redirect",
    "redirect_url",
    "target",
    "destination",
    "dest",
    "to",
    "next",
    "return",
    "returnurl",
    "return_url",
    "continue",
    "link",
    "href",
    "r",
];

fn looks_like_wrapper(url: &Url) -> bool {
    if WRAPPER_HOSTS.contains(&url.host.as_str())
        || url.host.ends_with(".safelinks.protection.outlook.com")
        || url.host.starts_with("click.")
        || url.host.starts_with("trk.")
        || url.host.starts_with("track.")
        || url.host.starts_with("links.")
    {
        return true;
    }
    let path = url.path.to_ascii_lowercase();
    [
        "/redirect",
        "/click",
        "/track",
        "/l.php",
        "/url",
        "/out",
        "/away",
    ]
    .iter()
    .any(|p| path == *p || path.starts_with(&format!("{p}/")) || path.ends_with(p))
}

/// Outcome of link sanitization, for the compiler's removal report.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinkReport {
    /// Tracking parameters removed.
    pub tracking_params_removed: usize,
    /// Redirect wrappers unwrapped.
    pub wrappers_unwrapped: usize,
}

/// Sanitize an author-supplied link for emission in an edition.
///
/// Rules, in order:
/// 1. Entity/control-character tricks are the caller's job to decode first;
///    here any control/space/backslash rejects the link outright.
/// 2. Only `https`, `http`, `mailto` and pure `#fragment` links survive.
///    `javascript:`, `data:`, `vbscript:`, `file:`, `blob:` etc. are dropped.
/// 3. Redirect wrappers are unwrapped (max 3 levels) to their destination.
/// 4. Tracking parameters (`utm_*`, `fbclid`, `gclid`, ...) are stripped.
/// 5. Credentials in the authority reject the link.
///
/// Returns `None` when the link must not be emitted at all.
#[must_use]
pub fn sanitize_link(raw: &str) -> Option<(String, LinkReport)> {
    let mut report = LinkReport::default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(frag) = trimmed.strip_prefix('#') {
        if frag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
        {
            return Some((format!("#{frag}"), report));
        }
        return None;
    }
    // Protocol-relative URLs are pinned to https rather than inherited.
    let candidate = if let Some(rest) = trimmed.strip_prefix("//") {
        format!("https://{rest}")
    } else {
        trimmed.to_string()
    };
    let mut url = parse(&candidate).ok()?;
    for _ in 0..3 {
        if !matches!(url.scheme.as_str(), "https" | "http") {
            break;
        }
        if !looks_like_wrapper(&url) {
            break;
        }
        let Some(query) = url.query.clone() else {
            break;
        };
        let mut unwrapped: Option<Url> = None;
        let mut saw_wrapper_param = false;
        for (name, value) in query_pairs(&query) {
            if WRAPPER_PARAMS.iter().any(|p| p.eq_ignore_ascii_case(name)) {
                saw_wrapper_param = true;
                if let Some(decoded) = percent_decode(value) {
                    if let Ok(inner) = parse(decoded.trim()) {
                        if matches!(inner.scheme.as_str(), "https" | "http") {
                            unwrapped = Some(inner);
                            break;
                        }
                    }
                }
            }
        }
        match unwrapped {
            Some(inner) => {
                url = inner;
                report.wrappers_unwrapped += 1;
            }
            // A wrapper-shaped URL carrying a destination parameter
            // that does not unwrap to http(s) (javascript:, data:,
            // relative, double-encoded, garbage) is dropped whole:
            // keeping the outer tracking link would emit exactly the
            // redirector this engine exists to remove, and a
            // downstream fetcher may decode the inner target
            // differently than we do.
            None if saw_wrapper_param => return None,
            None => break,
        }
    }
    match url.scheme.as_str() {
        "https" | "http" => {
            // Newsletter links must be fully-qualified: single-label hosts
            // (localhost, intranet names, bare numbers like the fuzz-found
            // `//0////javascript:...`) are never legitimate destinations.
            if !url.host.starts_with('[') && !url.host.contains('.') {
                return None;
            }
            // SSRF / intranet targets are never legitimate newsletter
            // destinations, in any encoding a downstream fetcher
            // might decode differently (octal/hex/short IPv4 forms,
            // IPv4-mapped IPv6, localhost subdomains, ...).
            if is_non_public_host(&url.host) {
                return None;
            }
            // Scheme-like substrings in path/query are dropped as defence
            // in depth against downstream parsers re-interpreting them.
            let tail = format!(
                "{}?{}#{}",
                url.path.to_ascii_lowercase(),
                url.query.clone().unwrap_or_default().to_ascii_lowercase(),
                url.fragment
                    .clone()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
            );
            // Also check the percent-decoded tail: ?next=javascript%3A…
            // is the same payload to any downstream decoder.
            let decoded_tail = percent_decode(&tail).unwrap_or_default();
            if tail.contains("javascript:")
                || tail.contains("vbscript:")
                || tail.contains("data:text")
                || decoded_tail.contains("javascript:")
                || decoded_tail.contains("vbscript:")
                || decoded_tail.contains("data:text")
            {
                return None;
            }
        }
        "mailto" => {
            // Opaque part must be a plausible single address, no headers
            // smuggled through ?subject= etc. (header injection / tracking).
            let addr = &url.path;
            if url.query.is_some()
                || !addr.contains('@')
                || addr
                    .bytes()
                    .any(|b| b <= 0x20 || b == b'<' || b == b'>' || b == b',')
            {
                return None;
            }
            return Some((url.serialize(), report));
        }
        _ => return None,
    }
    if let Some(query) = &url.query {
        let kept: Vec<String> = query_pairs(query)
            .into_iter()
            .filter(|(name, _)| {
                if is_tracking_param(name) {
                    report.tracking_params_removed += 1;
                    false
                } else {
                    true
                }
            })
            .map(|(n, v)| {
                if v.is_empty() {
                    n.to_string()
                } else {
                    format!("{n}={v}")
                }
            })
            .collect();
        url.query = if kept.is_empty() {
            None
        } else {
            Some(kept.join("&"))
        };
    }
    Some((url.serialize(), report))
}

/// True when `host` (already lowercased by [`validate_host`]) names a
/// non-public destination: loopback, private, link-local (incl. the
/// cloud-metadata address), CGNAT, documentation, benchmarking,
/// multicast/reserved, unspecified, `localhost` and special-use
/// internal suffixes, in dotted, short (`127.1`), octal (`0177.0.0.1`),
/// hex (`0x7f.0.0.1`) and IPv6 (incl. IPv4-mapped/compatible, 6to4 and
/// NAT64 embeddings of a non-public IPv4) spellings.
///
/// A host whose labels are all numeric is an IP-literal attempt: if it
/// does not decode under `inet_aton` semantics it is rejected as
/// ambiguous rather than emitted for a downstream parser to guess at.
/// Hostnames that merely *resolve* to a private address (DNS
/// rebinding) cannot be decided here — this crate does no DNS; a
/// server-side fetcher must re-check the resolved address.
#[must_use]
pub fn is_non_public_host(host: &str) -> bool {
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.rsplit('.').next() == Some("local") // host is lowercased
        || host.ends_with(".internal")
        || host == "home.arpa"
        || host.ends_with(".home.arpa")
    {
        return true;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return is_non_public_ipv6(inner);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().all(|l| parse_ip_number(l).is_some()) {
        // Numeric host: decode inet_aton-style or reject as ambiguous.
        return match decode_ipv4_loose(&labels) {
            Some(ip) => is_non_public_ipv4(ip),
            None => true,
        };
    }
    false
}

/// One `inet_aton` number: decimal, `0x` hex, or leading-`0` octal.
/// `None` when the label is not numeric at all; a numeric label that
/// overflows still returns `Some(u64::MAX)` so the caller treats the
/// host as an (invalid) IP attempt, never as a DNS name.
fn parse_ip_number(label: &str) -> Option<u64> {
    if label.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(hex) = label.strip_prefix("0x") {
        (hex, 16)
    } else if label.len() > 1 && label.starts_with('0') {
        (label, 8)
    } else {
        (label, 10)
    };
    if digits.is_empty()
        || !digits
            .bytes()
            .all(|b| (b as char).is_digit(radix))
    {
        return None;
    }
    Some(u64::from_str_radix(digits, radix).unwrap_or(u64::MAX))
}

/// `inet_aton` decoding: 1-4 parts, the last part fills the remaining
/// bytes (`127.1` == `127.0.0.1`, `2130706433` == `127.0.0.1`).
fn decode_ipv4_loose(labels: &[&str]) -> Option<[u8; 4]> {
    if labels.is_empty() || labels.len() > 4 {
        return None;
    }
    let mut parts = [0u64; 4];
    for (i, label) in labels.iter().enumerate() {
        parts[i] = parse_ip_number(label)?;
    }
    let n = labels.len();
    for &part in &parts[..n - 1] {
        if part > 0xff {
            return None;
        }
    }
    let last_max: u64 = match n {
        1 => 0xffff_ffff,
        2 => 0xff_ffff,
        3 => 0xffff,
        _ => 0xff,
    };
    if parts[n - 1] > last_max {
        return None;
    }
    let mut ip = [0u8; 4];
    for i in 0..n - 1 {
        ip[i] = u8::try_from(parts[i]).unwrap_or(0xff); // checked <= 0xff above
    }
    let last = parts[n - 1];
    let tail = 4 - (n - 1);
    for i in 0..tail {
        ip[n - 1 + i] = u8::try_from((last >> (8 * (tail - 1 - i))) & 0xff).unwrap_or(0xff);
    }
    Some(ip)
}

fn is_non_public_ipv4(ip: [u8; 4]) -> bool {
    let [a, b, c, _] = ip;
    a == 0                                  // 0.0.0.0/8 "this host"
        || a == 10                          // private
        || a == 127                         // loopback
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64/10
        || (a == 169 && b == 254)           // link-local / metadata
        || (a == 172 && (16..=31).contains(&b)) // private 172.16/12
        || (a == 192 && b == 0 && c == 0)   // 192.0.0.0/24 special
        || (a == 192 && b == 0 && c == 2)   // TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // 6to4 relay (deprecated)
        || (a == 192 && b == 168)           // private
        || (a == 198 && (b == 18 || b == 19)) // benchmarking 198.18/15
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || a >= 224 // multicast + reserved + broadcast
}

fn is_non_public_ipv6(inner: &str) -> bool {
    // Unparseable IPv6 literal (validate_host only checks the charset):
    // ambiguous, never emit.
    let Ok(addr) = inner.parse::<std::net::Ipv6Addr>() else {
        return true;
    };
    let seg = addr.segments();
    if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
        return true;
    }
    // Link-local fe80::/10, unique-local fc00::/7, site-local
    // fec0::/10 (deprecated), documentation 2001:db8::/32,
    // benchmarking 2001:2::/48, discard 100::/64, Teredo 2001::/32.
    if (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || (seg[0] == 0x2001 && seg[1] == 0x0002)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
        || (seg[0] == 0x2001 && seg[1] == 0)
    {
        return true;
    }
    let embedded_v4 = |hi: u16, lo: u16| {
        let (h, l) = (hi.to_be_bytes(), lo.to_be_bytes());
        is_non_public_ipv4([h[0], h[1], l[0], l[1]])
    };
    // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d.
    if seg[..5] == [0, 0, 0, 0, 0] && (seg[5] == 0xffff || seg[5] == 0) {
        return embedded_v4(seg[6], seg[7]);
    }
    // 6to4 2002::/16 embeds the IPv4 in segments 1-2; NAT64
    // 64:ff9b::/96 and local-use 64:ff9b:1::/48 embed it in 6-7.
    if seg[0] == 0x2002 {
        return embedded_v4(seg[1], seg[2]);
    }
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] <= 0x0001 {
        return embedded_v4(seg[6], seg[7]);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_public_hosts_rejected_in_every_spelling() {
        for url in [
            "https://127.0.0.1/admin",
            "https://127.1/admin",
            "https://0177.0.0.1/admin",
            "https://0x7f.0.0.1/admin",
            "https://10.0.0.5/",
            "https://172.31.255.1/",
            "https://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "https://0.0.0.0/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:7f00:1]/",
            "https://[2002:7f00:1::]/",
            "https://app.localhost/",
            "https://printer.local/",
            "//127.0.0.1/admin",
            "https://track.example/click?url=https%3A%2F%2F127.0.0.1%2F",
            "https://track.example/click?url=javascript%3Aalert(1)",
        ] {
            assert!(sanitize_link(url).is_none(), "must drop {url}");
        }
    }

    #[test]
    fn public_hosts_still_emitted() {
        for url in [
            "https://example.org/page?id=7",
            "https://8.8.8.8/",
            "https://[2606:4700:4700::1111]/",
            "https://172.32.0.1/",
            "https://192.169.0.1/",
        ] {
            assert!(sanitize_link(url).is_some(), "must keep {url}");
        }
    }
}
