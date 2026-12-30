//! Minimal, strict URL handling for the anti-tracking compiler.
//!
//! Tier-S strictness on top of the original subset: IDN/punycode hosts
//! are rejected outright (homograph fail-closed; a newsletter link must
//! use a plain ASCII host), numeric/hex/octal IP spellings and
//! private/reserved IP literals are rejected, lookalikes of the ROUT /
//! Delplanche domains are rejected, known redirect wrappers that cannot
//! be unwrapped are dropped instead of emitted, and generic
//! open-redirect parameters (`?redirect=`, `?next=`, ...) are unwrapped
//! or dropped, never passed through as a tracking hop.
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
        || input.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || b == b'\\'
                || b == b'"'
                || b == b'<'
                || b == b'>'
                || b == b'`'
                || b == b'{'
                || b == b'}'
                || b == b'|'
                || b == b'^'
        })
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
        // IDN homograph fail-closed: punycode labels are indistinguishable
        // from the ASCII domain they imitate in most mail clients, and a
        // decoded-label script check would need full Unicode confusable
        // tables in the TCB. Reject every xn-- label; legitimate IDN
        // destinations must be linked through an ASCII host.
        if label
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("xn--"))
        {
            return Err(UrlError::BadHost);
        }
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
    "gclsrc",
    "_ga",
    "_gl",
    "_gcl_au",
    "_fbp",
    "_fbc",
    "fb_action_ids",
    "fb_action_types",
    "fb_ref",
    "fb_source",
    "action_object_map",
    "action_type_map",
    "action_ref_map",
    "_openstat",
    "openstat",
    "ysclid",
    "__hstc",
    "__hssc",
    "__hsfp",
    "_bta_tid",
    "_bta_c",
    "ref",
    "referrer",
    "campaign_id",
    "ad_id",
    "click_id",
    "clickid",
    "tracking_id",
    "subscriber_id",
    "recipient_id",
];

fn is_tracking_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utm_")
        || lower.starts_with("pk_")
        || lower.starts_with("mtm_")
        || lower.starts_with("matomo_")
        || lower.starts_with("piwik_")
        || lower.starts_with("hsa_")
        || lower.starts_with("fb_")
        || lower.starts_with("ga_")
        || lower.starts_with("gad_")
        || lower.starts_with("trk_")
        || lower.starts_with("mc_")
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

/// Outcome of link sanitization, for the compiler's removal report.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinkReport {
    /// Tracking parameters removed.
    pub tracking_params_removed: usize,
    /// Redirect wrappers unwrapped.
    pub wrappers_unwrapped: usize,
}

/// Domains whose lookalikes are phishing by construction. ROUT /
/// Delplanche only.
const PROTECTED_DOMAINS: &[&str] = &[
    "rout.be",
    "routpost.eu",
    "routmail.eu",
    "delplanche.com",
    "delplanche.cloud",
];

/// Confusable skeleton: digit/letter swaps and digraphs that render
/// alike in mail-client fonts (`r0ut`, `rnicrosoft`-style `rn`->`m`,
/// `vv`->`w`, `cl`->`d`), hyphens removed.
fn skeleton(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len());
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() {
            match &lower[i..i + 2] {
                "rn" => {
                    out.push('m');
                    i += 2;
                    continue;
                }
                "vv" => {
                    out.push('w');
                    i += 2;
                    continue;
                }
                "cl" => {
                    out.push('d');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let c = bytes[i] as char;
        match c {
            '-' | '.' => {}
            '0' => out.push('o'),
            '1' => out.push('l'),
            '3' => out.push('e'),
            '5' => out.push('s'),
            '8' => out.push('b'),
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

/// True when `host` imitates a protected domain without being it (or a
/// subdomain of it): `r0ut.be`, `routbe.com`, `rout.be.evil.example`,
/// `rout-post.eu`, `de1planche.com`, ...
fn is_protected_lookalike(host: &str) -> bool {
    for protected in PROTECTED_DOMAINS {
        if host == *protected || host.ends_with(&format!(".{protected}")) {
            return false;
        }
    }
    let labels: Vec<&str> = host.split('.').collect();
    for protected in PROTECTED_DOMAINS {
        let p_labels: Vec<&str> = protected.split('.').collect();
        // Protected domain smuggled as a subdomain of another registrable
        // domain: rout.be.evil.example, evil.routpost.eu.example.
        if labels.len() > p_labels.len() {
            for window in labels.windows(p_labels.len()) {
                if window == p_labels.as_slice() {
                    return true;
                }
            }
        }
        // Skeleton of the registrable pair, and of the registrable label
        // alone (routbe.com imitates rout.be with the dot removed).
        if labels.len() >= 2 {
            let pair = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
            if skeleton(&pair) == skeleton(protected) {
                return true;
            }
            if skeleton(labels[labels.len() - 2]) == skeleton(protected) {
                return true;
            }
        }
    }
    false
}

fn is_private_ipv4(octets: [u32; 4]) -> bool {
    let [a, b, _, _] = octets;
    matches!(a, 0 | 10 | 127)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && matches!(b, 0 | 88 | 168))
        || (a == 198 && matches!(b, 18 | 19 | 51))
        || (a == 203 && b == 0)
        || a >= 224
}

/// Reject IP-literal hosts that are private/reserved, and every
/// non-canonical numeric spelling (`2130706433`, `0x7f.0.0.1`,
/// `0177.0.0.1`, `127.1`) that some resolver still interprets as an IP.
fn host_is_forbidden_ip(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return ipv6_is_forbidden(inner);
    }
    let labels: Vec<&str> = host.split('.').collect();
    let numericish = labels.iter().all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || (label.len() > 2
                    && label.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"))
                    && label[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if !numericish {
        return false;
    }
    // Canonical dotted decimal only, and only when public.
    if labels.len() != 4 {
        return true;
    }
    let mut octets = [0u32; 4];
    for (slot, label) in octets.iter_mut().zip(labels.iter()) {
        if label.len() > 1 && label.starts_with('0') {
            return true; // octal spelling
        }
        match label.parse::<u32>() {
            Ok(n) if n <= 255 => *slot = n,
            _ => return true,
        }
    }
    is_private_ipv4(octets)
}

fn ipv6_is_forbidden(inner: &str) -> bool {
    // Expand to 8 groups; a dotted-decimal tail counts as two groups.
    let mut groups: Vec<u32> = Vec::new();
    let (head, tail) = match inner.split_once("::") {
        Some((h, t)) => (h, Some(t)),
        None => (inner, None),
    };
    let parse_side = |side: &str, groups: &mut Vec<u32>| -> bool {
        if side.is_empty() {
            return true;
        }
        for part in side.split(':') {
            if part.contains('.') {
                let octets: Vec<&str> = part.split('.').collect();
                if octets.len() != 4 {
                    return false;
                }
                let mut nums = [0u32; 4];
                for (slot, octet) in nums.iter_mut().zip(octets.iter()) {
                    match octet.parse::<u32>() {
                        Ok(n) if n <= 255 => *slot = n,
                        _ => return false,
                    }
                }
                groups.push((nums[0] << 8) | nums[1]);
                groups.push((nums[2] << 8) | nums[3]);
                if is_private_ipv4(nums) {
                    // Recorded via a sentinel group check below.
                    groups.push(0x1_0000);
                }
            } else {
                match u32::from_str_radix(part, 16) {
                    Ok(n) if n <= 0xffff => groups.push(n),
                    _ => return false,
                }
            }
        }
        true
    };
    if !parse_side(head, &mut groups) {
        return true;
    }
    if let Some(tail) = tail {
        let mut tail_groups: Vec<u32> = Vec::new();
        if !parse_side(tail, &mut tail_groups) {
            return true;
        }
        if groups.len() + tail_groups.len() > 8 {
            return true;
        }
        let zeros = 8 - groups.len() - tail_groups.len().min(8);
        groups.extend(std::iter::repeat_n(0, zeros));
        groups.extend(tail_groups);
    }
    if groups.iter().any(|g| *g > 0xffff) {
        return true; // private IPv4 tail sentinel
    }
    if groups.len() != 8 {
        return true;
    }
    let first = groups[0];
    groups.iter().all(|g| *g == 0) // :: unspecified
        || (groups[..7].iter().all(|g| *g == 0) && groups[7] == 1) // ::1 loopback
        || (first & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (first & 0xfe00) == 0xfc00 // fc00::/7 unique-local
        || (first & 0xff00) == 0xff00 // ff00::/8 multicast
        || (first == 0x0100 && groups[1] == 0 && groups[2] == 0 && groups[3] == 0)
    // 100::/64 discard
}

/// Percent-decode repeatedly (bounded) for *inspection* of smuggled
/// schemes. The inspected form is never emitted.
fn decode_layers(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..3 {
        match percent_decode(&current) {
            Some(decoded) if decoded != current => current = decoded,
            _ => break,
        }
    }
    current
}

fn tail_is_dangerous(url: &Url) -> bool {
    let raw = format!(
        "{}?{}#{}",
        url.path,
        url.query.as_deref().unwrap_or_default(),
        url.fragment.as_deref().unwrap_or_default()
    );
    let decoded = decode_layers(&raw).to_ascii_lowercase();
    // Strip whitespace/control characters some downstream parsers ignore
    // inside a scheme (java<TAB>script: after percent-decoding).
    let compact: String = decoded.chars().filter(|c| (*c as u32) > 0x20).collect();
    [
        "javascript:",
        "vbscript:",
        "data:text/html",
        "data:application/xhtml",
        "file://",
        "blob:",
    ]
    .iter()
    .any(|needle| compact.contains(needle))
}

/// Strong open-redirect parameter names checked on *any* host.
const GENERIC_REDIRECT_PARAMS: &[&str] = &[
    "redirect",
    "redirect_url",
    "redirect_uri",
    "return",
    "return_url",
    "returnurl",
    "return_to",
    "continue",
    "target",
    "destination",
    "dest",
    "next",
    "to",
    "url",
    "uri",
    "link",
    "href",
    "u",
];

fn scheme_like(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    for b in bytes {
        if *b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || *b == b'+' || *b == b'-' || *b == b'.') {
            return false;
        }
    }
    false
}

/// Interpret a wrapper destination value. `Some(url)` unwraps,
/// `None` means the value is present but not a safe destination.
fn parse_destination(value: &str) -> Option<Url> {
    let mut candidate = value.trim().to_string();
    for _ in 0..4 {
        if candidate
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
        {
            return None;
        }
        let pinned = if let Some(rest) = candidate.strip_prefix("//") {
            format!("https://{rest}")
        } else {
            candidate.clone()
        };
        if let Ok(url) = parse(&pinned) {
            if matches!(url.scheme.as_str(), "https" | "http") && !url.host.is_empty() {
                return Some(url);
            }
            return None; // javascript:/data:/mailto: destination: drop
        }
        // Not parseable yet: one more percent-decode layer (double-encoded
        // wrappers), then retry. A value that already parsed above is
        // never decoded further, so destination query encoding survives.
        match percent_decode(&candidate) {
            Some(decoded) if decoded != candidate => candidate = decoded,
            _ => return None,
        }
    }
    None
}

enum WrapperAction {
    /// Not a wrapper (or only a relative return path): keep as-is.
    Keep,
    /// Unwrap to this destination.
    Unwrap(Url),
    /// Wrapper with a missing/invalid destination: drop the link.
    Drop,
}

fn wrapper_action(url: &Url) -> WrapperAction {
    let known_host = WRAPPER_HOSTS.contains(&url.host.as_str())
        || url.host.ends_with(".safelinks.protection.outlook.com")
        || url.host.starts_with("click.")
        || url.host.starts_with("trk.")
        || url.host.starts_with("track.")
        || url.host.starts_with("links.");
    let wrapper_path = {
        let path = url.path.to_ascii_lowercase();
        [
            "/redirect",
            "/click",
            "/track",
            "/l.php",
            "/url",
            "/out",
            "/away",
            "/r",
            "/go",
            "/redir",
            "/link",
        ]
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}/")) || path.ends_with(p))
    };
    let Some(query) = &url.query else {
        // A known click-tracking host without a destination parameter is
        // still a tracking hop (t.co/abc): drop it.
        return if known_host {
            WrapperAction::Drop
        } else {
            WrapperAction::Keep
        };
    };
    for (name, value) in query_pairs(query) {
        let decoded_name = percent_decode(name).unwrap_or_else(|| name.to_string());
        let in_wrapper_params = WRAPPER_PARAMS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&decoded_name));
        let in_generic_params = GENERIC_REDIRECT_PARAMS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&decoded_name));
        if !in_wrapper_params && !in_generic_params {
            continue;
        }
        let decoded_value = decode_layers(value);
        let looks_absolute = decoded_value.starts_with("//")
            || scheme_like(decoded_value.trim())
            || decoded_value.contains("://");
        if known_host || wrapper_path {
            if in_wrapper_params {
                return match parse_destination(value) {
                    Some(inner) => WrapperAction::Unwrap(inner),
                    None => WrapperAction::Drop,
                };
            }
        } else if in_generic_params && looks_absolute {
            return match parse_destination(value) {
                Some(inner) => WrapperAction::Unwrap(inner),
                None => WrapperAction::Drop,
            };
        }
    }
    if known_host {
        WrapperAction::Drop
    } else {
        WrapperAction::Keep
    }
}

/// True when `host` names a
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
    // Normalise here, not only in validate_host: this is a public
    // API and a fetcher re-checking a redirect Location may hand it
    // `LOCALHOST.`, `0X7F.0.0.1` or `127.0.0.1.` verbatim. All of
    // those resolved as loopback downstream while slipping past a
    // lowercase/no-trailing-dot assumption (Blok B re-verify).
    let lowered = host.trim_end_matches('.').to_ascii_lowercase();
    let host = lowered.as_str();
    if host.is_empty()
        || host == "localhost"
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
    if digits.is_empty() || !digits.bytes().all(|b| (b as char).is_digit(radix)) {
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

/// True when a *resolved* address is non-public. This is the DNS
/// rebinding half of the SSRF defence that [`is_non_public_host`]
/// cannot provide: a public hostname may resolve (or re-resolve,
/// between check and connect, or on a redirect hop) to a private
/// address. Any server-side fetcher MUST, for every hop:
/// 1. resolve the host itself,
/// 2. require [`resolved_addresses_are_public`] on the full answer,
/// 3. connect to a validated address (pin it; keep the hostname for
///    TLS SNI / certificate verification), never re-resolve by name,
/// 4. repeat from step 1 for every redirect Location.
/// Skipping step 3 reopens the TOCTOU rebinding window even with
/// step 2 done. This crate does no DNS and no connecting; it owns
/// the classification so host-check and address-check cannot drift.
#[must_use]
pub fn is_non_public_ip(addr: std::net::IpAddr) -> bool {
    match addr {
        std::net::IpAddr::V4(v4) => is_non_public_ipv4(v4.octets()),
        std::net::IpAddr::V6(v6) => is_non_public_ipv6(&v6.to_string()),
    }
}

/// Fail-closed verdict on a DNS answer: empty answers and answers
/// mixing public with non-public addresses (the classic rebinding
/// shape: one A record for the checker, one for the connector) are
/// both refused. Every returned address must be public.
#[must_use]
pub fn resolved_addresses_are_public(addrs: &[std::net::IpAddr]) -> bool {
    !addrs.is_empty() && addrs.iter().all(|addr| !is_non_public_ip(*addr))
}

fn mailto_is_valid(url: &Url) -> bool {
    if url.query.is_some() || url.fragment.is_some() {
        return false;
    }
    let addr = &url.path;
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b))
    {
        return false;
    }
    // Domain through the same host validator: ASCII only, no xn--, no
    // trailing dot/underscore, and it must be fully qualified.
    match validate_host(domain) {
        Ok(host) => {
            host.contains('.')
                && !host_is_forbidden_ip(&host)
                && !is_non_public_host(&host)
                && !is_protected_lookalike(&host)
        }
        Err(_) => false,
    }
}

/// Sanitize an author-supplied link for emission in an edition.
///
/// Rules, in order:
/// 1. Entity/control-character tricks are the caller's job to decode first;
///    here any control/space/backslash rejects the link outright.
/// 2. Only `https`, `http`, `mailto` and pure `#fragment` links survive.
///    `javascript:`, `data:`, `vbscript:`, `file:`, `blob:` etc. are dropped.
/// 3. Redirect wrappers are unwrapped (max 8 levels) to their destination;
///    a wrapper that cannot be unwrapped is dropped, never emitted as a
///    tracking hop. Generic open-redirect parameters are treated the same.
/// 4. Tracking parameters (`utm_*`, `fbclid`, `gclid`, ...) are stripped,
///    including percent-encoded parameter names and `;` separators.
/// 5. Credentials, IDN/punycode hosts, private/reserved IP literals,
///    non-canonical numeric IP spellings, IPv4-embedded IPv6
///    (mapped/compatible/6to4/NAT64), localhost/internal suffixes
///    and ROUT/Delplanche lookalike
///    hosts reject the link.
///
/// Returns `None` when the link must not be emitted at all.
#[must_use]
pub fn sanitize_link(raw: &str) -> Option<(String, LinkReport)> {
    let mut report = LinkReport::default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Invisible/bidi characters anywhere in a link (host, path, query
    // or fragment) are display-spoofing smuggling: the reader sees a
    // different destination than the one that resolves.
    if trimmed.chars().any(|c| {
        matches!(c as u32, 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2069 | 0xfeff | 0x00ad | 0xe0001 | 0xe0020..=0xe007f)
    }) {
        return None;
    }
    if let Some(frag) = trimmed.strip_prefix('#') {
        if frag.contains(":~:") {
            return None; // scroll-to-text directive: tracking/highlight surface
        }
        if !frag.is_empty()
            && frag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
        {
            return Some((format!("#{frag}"), report));
        }
        return None;
    }
    // Protocol-relative URLs are pinned to https rather than inherited.
    // Triple-slash and slash-backslash spellings are smuggling, not URLs.
    if trimmed.starts_with("///") || trimmed.starts_with("/\\") {
        return None;
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix("//") {
        format!("https://{rest}")
    } else {
        trimmed.to_string()
    };
    let mut url = parse(&candidate).ok()?;
    for _ in 0..8 {
        if !matches!(url.scheme.as_str(), "https" | "http") {
            break;
        }
        match wrapper_action(&url) {
            WrapperAction::Keep => break,
            WrapperAction::Drop => return None,
            WrapperAction::Unwrap(inner) => {
                url = inner;
                report.wrappers_unwrapped += 1;
            }
        }
    }
    // Still a wrapper after the unwrap budget: drop, do not emit the hop.
    if matches!(url.scheme.as_str(), "https" | "http")
        && !matches!(wrapper_action(&url), WrapperAction::Keep)
    {
        return None;
    }
    match url.scheme.as_str() {
        "https" | "http" => {
            // Newsletter links must be fully-qualified: single-label hosts
            // (localhost, intranet names, bare numbers like the fuzz-found
            // `//0////javascript:...`) are never legitimate destinations.
            if url.host.is_empty()
                || (!url.host.starts_with('[') && !url.host.contains('.'))
                || host_is_forbidden_ip(&url.host)
                || is_non_public_host(&url.host)
                || is_protected_lookalike(&url.host)
            {
                return None;
            }
            // Protocol smuggling in the path: //host, /%2fhost, /%5chost
            // re-interpreted as an authority by downstream redirectors.
            let path_lower = url.path.to_ascii_lowercase();
            if path_lower.starts_with("//")
                || path_lower.starts_with("/%2f")
                || path_lower.starts_with("/%5c")
            {
                return None;
            }
            if tail_is_dangerous(&url) {
                return None;
            }
        }
        "mailto" => {
            if !mailto_is_valid(&url) {
                return None;
            }
            // Canonical lowercase domain; local part case is preserved.
            if let Some((local, domain)) = url.path.clone().split_once('@') {
                url.path = format!("{local}@{}", domain.to_ascii_lowercase());
            }
            return Some((url.serialize(), report));
        }
        _ => return None,
    }
    if let Some(query) = &url.query {
        // `;` is a separator for some downstream servers: split on both
        // and re-join canonically with `&`, so `?a=1;utm_source=x`
        // cannot smuggle a tracking parameter past the filter.
        let normalized = query.replace(';', "&");
        let kept: Vec<String> = query_pairs(&normalized)
            .into_iter()
            .filter(|(name, _)| {
                let decoded_name = percent_decode(name).unwrap_or_else(|| (*name).to_string());
                if is_tracking_param(&decoded_name) {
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
    if let Some(fragment) = &url.fragment {
        // Strip scroll-to-text directives and tracking parameters carried
        // in the fragment; keep a plain anchor only.
        let base = fragment.split(":~:").next().unwrap_or_default();
        if base.is_empty()
            || !base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_:.~/%".contains(&b))
        {
            url.fragment = None;
        } else {
            url.fragment = Some(base.to_string());
        }
    }
    Some((url.serialize(), report))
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
    fn non_public_host_normalises_case_and_trailing_dot() {
        // Direct-API callers (redirect re-check) may not lowercase.
        for host in [
            "LOCALHOST",
            "localhost.",
            "App.LocalHost.",
            "printer.LOCAL.",
            "0X7F.0.0.1",
            "127.0.0.1.",
            "0177.0.0.1.",
            "",
            ".",
        ] {
            assert!(is_non_public_host(host), "must flag {host:?}");
        }
        assert!(!is_non_public_host("Example.ORG."));
    }

    #[test]
    fn dns_rebinding_resolved_addresses_revalidated() {
        use std::net::IpAddr;
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let public6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        // The hostname itself is public and passes link emission...
        assert!(sanitize_link("https://example.org/page").is_some());
        // ...but its DNS answer decides connectability.
        assert!(resolved_addresses_are_public(&[public, public6]));
        assert!(!resolved_addresses_are_public(&[]));
        for bad in [
            "127.0.0.1",
            "10.0.0.5",
            "169.254.169.254",
            "192.168.1.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "2002:7f00:1::",
            "64:ff9b::a9fe:a9fe",
        ] {
            let addr: IpAddr = bad.parse().unwrap();
            assert!(is_non_public_ip(addr), "must flag {bad}");
            // Mixed public+private answer = rebinding shape: refuse
            // the whole answer, never pick the public one and hope
            // the connector picks the same.
            assert!(
                !resolved_addresses_are_public(&[public, addr]),
                "mixed answer with {bad} must be refused"
            );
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
