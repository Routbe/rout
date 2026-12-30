//! ROUT / Delplanche — strict HTTPS transport for rout-fetch.
//!
//! Design invariants (all fail-closed, no silent downgrade):
//! - TLS 1.3 only: rustls built without the `tls12` feature AND protocol
//!   versions pinned to TLS13 in code. Ring crypto provider.
//! - Pinned trust: operator `--ca-pem` replaces the root store entirely;
//!   otherwise Mozilla roots via webpki-roots. No system store, no
//!   "accept invalid certs" path exists in this file.
//! - Exact host allowlist: the URL host must equal an `--allow-host`
//!   entry (case-insensitive, no wildcards, no suffix matching).
//! - SSRF defence: DNS is resolved and EVERY returned address is
//!   classified before connecting; private/loopback/link-local/CGNAT/
//!   documentation/reserved/multicast addresses are rejected, and the
//!   TCP connection goes to a validated IP literal (no re-resolution,
//!   so no DNS-rebinding TOCTOU). SNI + certificate name still use the
//!   hostname. `--allow-private-test` exists for the local mock only
//!   and permits loopback exclusively — RFC1918 stays rejected.
//! - Zero redirects: any 3xx is an error, never followed.
//! - Strict HTTP/1.1: 200 only, Content-Length required (chunked and
//!   content-encoding rejected), header block capped, body byte-capped
//!   by the caller before allocation grows past the limit.
//! - Timeouts on connect/read/write.
//!
//! Sandbox ordering: `prepare()` (arg/CA parsing, DNS, IP validation)
//! runs BEFORE Landlock+seccomp; `get()` (socket, TLS, HTTP) runs
//! AFTER, inside the Fetch profile. DNS therefore never happens under
//! the sandbox and the sandbox never needs /etc/resolv.conf access.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub const HEADER_MAX_BYTES: usize = 16 * 1024;
pub const HEADER_MAX_COUNT: usize = 64;

#[derive(Debug, Clone)]
pub struct Url {
    pub host: String, // lowercased, brackets stripped for IPv6
    pub port: u16,
    pub path: String, // path + optional ?query, as sent on the wire
    pub explicit_port: bool,
}

impl Url {
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            if self.explicit_port {
                format!("[{}]:{}", self.host, self.port)
            } else {
                format!("[{}]", self.host)
            }
        } else if self.explicit_port {
            format!("{}:{}", self.host, self.port)
        } else {
            self.host.clone()
        }
    }
    /// Directory portion of the path (query dropped), ending in '/'.
    pub fn base_dir(&self) -> String {
        let path_only = self.path.split('?').next().unwrap_or("/");
        match path_only.rfind('/') {
            Some(i) => path_only[..=i].to_string(),
            None => "/".to_string(),
        }
    }
}

/// Strict URL parser. Only `https://host[:port]/path[?query]`.
/// Userinfo, fragments, backslashes, whitespace/control bytes, and
/// non-ASCII are rejected rather than normalised.
pub fn parse_url(s: &str) -> Result<Url, String> {
    if s.len() > 4096 {
        return Err("URL too long".into());
    }
    if !s.is_ascii() || s.bytes().any(|b| b <= b' ' || b == 0x7F || b == b'\\') {
        return Err("URL contains whitespace/control/backslash/non-ASCII".into());
    }
    if s.contains('#') {
        return Err("URL fragment rejected".into());
    }
    let rest = s
        .strip_prefix("https://")
        .ok_or("URL scheme must be https:// (plain http rejected)")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("URL host missing".into());
    }
    if authority.contains('@') {
        return Err("URL userinfo rejected".into());
    }
    let (host_raw, port, explicit_port) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped.find(']').ok_or("unterminated IPv6 host")?;
        let host = &stripped[..close];
        let tail = &stripped[close + 1..];
        if tail.is_empty() {
            (host, 443, false)
        } else if let Some(p) = tail.strip_prefix(':') {
            (host, parse_port(p)?, true)
        } else {
            return Err("garbage after IPv6 host".into());
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, parse_port(p)?, true),
            _ => (authority, 443, false),
        }
    };
    if host_raw.is_empty() {
        return Err("URL host missing".into());
    }
    let host = host_raw.to_ascii_lowercase();
    validate_host(&host)?;
    // Path: printable, %-escapes well-formed.
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err("bad percent-escape in URL path".into());
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(Url {
        host,
        port,
        path: path.to_string(),
        explicit_port,
    })
}

fn parse_port(p: &str) -> Result<u16, String> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad URL port: {p:?}"));
    }
    let port: u32 = p.parse().map_err(|_| "bad URL port".to_string())?;
    if port == 0 || port > 65535 {
        return Err("URL port out of range".into());
    }
    Ok(port as u16)
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return Err(format!("bad host: {host:?}"));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("bad host label in {host:?}"));
        }
    }
    Ok(())
}

/// True when connecting to `ip` must be refused. `allow_private_test`
/// permits loopback only (local mock); everything else stays refused.
pub fn ip_forbidden(ip: IpAddr, allow_private_test: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_forbidden(v4, allow_private_test),
        IpAddr::V6(v6) => ipv6_forbidden(v6, allow_private_test),
    }
}

fn ipv4_forbidden(ip: Ipv4Addr, allow_private_test: bool) -> bool {
    let o = ip.octets();
    if ip.is_loopback() {
        return !allow_private_test;
    }
    ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || o[0] == 0 // 0.0.0.0/8 "this host"
        || (o[0] == 100 && (64..128).contains(&o[1])) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF special
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved (incl. broadcast)
}

fn ipv6_forbidden(ip: Ipv6Addr, allow_private_test: bool) -> bool {
    if ip.is_loopback() {
        return !allow_private_test;
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let seg = ip.segments();
    if (seg[0] & 0xFFC0) == 0xFE80 {
        return true; // fe80::/10 link-local
    }
    if (seg[0] & 0xFE00) == 0xFC00 {
        return true; // fc00::/7 unique-local
    }
    if seg[0] == 0x2001 && seg[1] == 0x0DB8 {
        return true; // 2001:db8::/32 documentation
    }
    // IPv4-mapped / IPv4-compatible: classify the embedded IPv4.
    if seg[..5] == [0, 0, 0, 0, 0] && (seg[5] == 0xFFFF || seg[5] == 0) {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        if !(v4.is_unspecified()) {
            return ipv4_forbidden(v4, allow_private_test);
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct Options {
    pub allow_hosts: Vec<String>,
    /// PEM bundle pinning the trust root; None = webpki-roots.
    pub ca_pem: Option<Vec<u8>>,
    pub allow_private_test: bool,
    pub timeout: Duration,
}

/// A validated request ready to execute inside the sandbox: DNS done,
/// every address classified, TLS config built. `get()` only connects.
#[derive(Debug)]
pub struct Prepared {
    pub url: Url,
    addrs: Vec<SocketAddr>,
    config: Arc<ClientConfig>,
    timeout: Duration,
}

pub fn prepare(url_str: &str, opts: &Options) -> Result<Prepared, String> {
    let url = parse_url(url_str)?;
    if opts.allow_hosts.is_empty() {
        return Err("no --allow-host given; refusing unpinned host".into());
    }
    let allowed = opts.allow_hosts.iter().any(|h| {
        h.trim()
            .trim_matches(['[', ']'])
            .eq_ignore_ascii_case(&url.host)
    });
    if !allowed {
        return Err(format!(
            "host {} not in --allow-host list {:?} (exact match required)",
            url.host, opts.allow_hosts
        ));
    }
    let addrs = resolve_validated(&url, opts.allow_private_test)?;
    let config = build_client_config(opts.ca_pem.as_deref())?;
    Ok(Prepared {
        url,
        addrs,
        config,
        timeout: opts.timeout,
    })
}

impl Prepared {
    /// Same validated host/addresses/config, different path (manifest
    /// targets live next to the manifest on the same pinned host).
    pub fn with_path(&self, path: String) -> Prepared {
        let mut url = self.url.clone();
        url.path = path;
        Prepared {
            url,
            addrs: self.addrs.clone(),
            config: Arc::clone(&self.config),
            timeout: self.timeout,
        }
    }
}

fn resolve_validated(url: &Url, allow_private_test: bool) -> Result<Vec<SocketAddr>, String> {
    let mut addrs: Vec<SocketAddr> = if let Ok(ip) = url.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, url.port)]
    } else {
        (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution for {} failed: {e}", url.host))?
            .collect()
    };
    addrs.sort();
    addrs.dedup();
    if addrs.is_empty() {
        return Err(format!("DNS for {} returned no addresses", url.host));
    }
    // ANY forbidden address poisons the whole answer (rebinding/mixed
    // answers must not let us pick the "good" one and hope).
    for addr in &addrs {
        if ip_forbidden(addr.ip(), allow_private_test) {
            return Err(format!(
                "resolved address {} for {} is private/loopback/reserved; \
                 refusing (SSRF guard{})",
                addr.ip(),
                url.host,
                if allow_private_test {
                    ", --allow-private-test permits loopback only"
                } else {
                    ""
                }
            ));
        }
    }
    Ok(addrs)
}

fn build_client_config(ca_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>, String> {
    let roots = match ca_pem {
        Some(pem) => {
            let certs = parse_pem_certs(pem)?;
            if certs.is_empty() {
                return Err("--ca-pem contains no CERTIFICATE block".into());
            }
            if certs.len() > 8 {
                return Err("--ca-pem contains more than 8 certificates".into());
            }
            let mut store = RootCertStore::empty();
            for cert in certs {
                store
                    .add(CertificateDer::from(cert))
                    .map_err(|e| format!("--ca-pem certificate rejected: {e}"))?;
            }
            store
        }
        None => RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Extract DER bytes from PEM CERTIFICATE blocks (strict base64).
pub fn parse_pem_certs(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if pem.len() > 256 * 1024 {
        return Err("PEM bundle too large".into());
    }
    let text = std::str::from_utf8(pem).map_err(|_| "PEM is not UTF-8".to_string())?;
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = after
            .find("-----END CERTIFICATE-----")
            .ok_or("unterminated PEM CERTIFICATE block")?;
        let b64: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        certs.push(base64_decode(&b64).ok_or("invalid base64 in PEM block")?);
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    Ok(certs)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && chunk[3] != b'=') || (pad == 2 && chunk[2] != b'=') {
            return None;
        }
        let mut acc: u32 = 0;
        for &b in chunk {
            acc = (acc << 6) | if b == b'=' { 0 } else { val(b)? };
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

pub struct Response {
    pub body: Vec<u8>,
    pub tls_version: String,
    pub cipher_suite: String,
    pub peer: SocketAddr,
}

/// Execute the prepared GET. Call AFTER the sandbox is applied.
/// `max_bytes` is a hard body cap enforced while reading.
pub fn get(prepared: &Prepared, max_bytes: u64) -> Result<Response, String> {
    // Fall through to the next address ONLY on connect failure.
    // A TLS or HTTP rejection (bad cert, redirect, oversize) is a
    // verdict about the pinned host, not a reason to try another IP.
    let mut errors: Vec<String> = Vec::new();
    for addr in &prepared.addrs {
        match get_from(prepared, *addr, max_bytes) {
            Ok(r) => return Ok(r),
            Err((true, e)) => errors.push(format!("{addr}: {e}")),
            Err((false, e)) => {
                return Err(format!(
                    "HTTPS GET {} via {addr} rejected: {e}",
                    prepared.url.authority()
                ));
            }
        }
    }
    Err(format!(
        "HTTPS GET {} failed on all {} address(es): {}",
        prepared.url.authority(),
        prepared.addrs.len(),
        errors.join("; ")
    ))
}

/// Err((retryable, message)): retryable only for TCP connect failure.
fn get_from(
    prepared: &Prepared,
    addr: SocketAddr,
    max_bytes: u64,
) -> Result<Response, (bool, String)> {
    let tcp = TcpStream::connect_timeout(&addr, prepared.timeout)
        .map_err(|e| (true, format!("connect {addr}: {e}")))?;
    get_connected(prepared, addr, tcp, max_bytes).map_err(|e| (false, e))
}

fn get_connected(
    prepared: &Prepared,
    addr: SocketAddr,
    tcp: TcpStream,
    max_bytes: u64,
) -> Result<Response, String> {
    tcp.set_read_timeout(Some(prepared.timeout))
        .map_err(|e| format!("set read timeout: {e}"))?;
    tcp.set_write_timeout(Some(prepared.timeout))
        .map_err(|e| format!("set write timeout: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let server_name: ServerName<'static> = if let Ok(ip) = prepared.url.host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(prepared.url.host.clone())
            .map_err(|_| format!("invalid server name {}", prepared.url.host))?
    };
    let conn = ClientConnection::new(Arc::clone(&prepared.config), server_name)
        .map_err(|e| format!("TLS client init: {e}"))?;
    let mut stream = StreamOwned::new(conn, tcp);

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ROUT-fetch\r\n\
         Accept: application/octet-stream\r\nAccept-Encoding: identity\r\n\
         Connection: close\r\n\r\n",
        prepared.url.path,
        prepared.url.authority()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("TLS handshake/write to {}: {e}", prepared.url.host))?;
    stream.flush().map_err(|e| format!("TLS flush: {e}"))?;

    // Read header block first (capped), then exactly Content-Length.
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > HEADER_MAX_BYTES {
            return Err(format!("response headers exceed {HEADER_MAX_BYTES} bytes"));
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("TLS read from {}: {e}", prepared.url.host))?;
        if n == 0 {
            return Err("connection closed before response headers complete".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = parse_response_head(&buf[..header_end], max_bytes)?;
    let mut body: Vec<u8> = buf[header_end..].to_vec();
    if body.len() as u64 > head.content_length {
        return Err("response body longer than Content-Length (smuggling guard)".into());
    }
    while (body.len() as u64) < head.content_length {
        let want = ((head.content_length - body.len() as u64) as usize).min(chunk.len());
        let n = stream
            .read(&mut chunk[..want])
            .map_err(|e| format!("TLS body read: {e}"))?;
        if n == 0 {
            return Err(format!(
                "connection closed with body {}/{} bytes",
                body.len(),
                head.content_length
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let tls_version = match stream.conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(v) => format!("{v:?}"),
        None => "unknown".to_string(),
    };
    if tls_version != "TLSv1.3" {
        return Err(format!("negotiated {tls_version}, TLS 1.3 required"));
    }
    let cipher_suite = stream
        .conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "unknown".into());
    Ok(Response {
        body,
        tls_version,
        cipher_suite,
        peer: addr,
    })
}

#[derive(Debug)]
struct ResponseHead {
    content_length: u64,
}

fn parse_response_head(head: &[u8], max_bytes: u64) -> Result<ResponseHead, String> {
    let text = std::str::from_utf8(head).map_err(|_| "response headers not UTF-8".to_string())?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or("empty response")?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("bad HTTP version in status line: {status_line:?}"));
    }
    let status: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(format!("bad HTTP status line: {status_line:?}"))?;
    let mut content_length: Option<u64> = None;
    let mut location: Option<String> = None;
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > HEADER_MAX_COUNT {
            return Err("too many response headers".into());
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(format!("malformed response header: {line:?}"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err("duplicate Content-Length (smuggling guard)".into());
                }
                content_length = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("bad Content-Length: {value:?}"))?,
                );
            }
            "transfer-encoding" => {
                return Err(format!(
                    "Transfer-Encoding {value:?} rejected (Content-Length required)"
                ));
            }
            "content-encoding" if !value.eq_ignore_ascii_case("identity") => {
                return Err(format!("Content-Encoding {value:?} rejected"));
            }
            "content-encoding" => {}
            "location" => location = Some(value.to_string()),
            _ => {}
        }
    }
    if (300..400).contains(&status) {
        // Never followed. Location is reported scheme+host only: the
        // path/query of a signed URL must not land in logs.
        let dest = location
            .as_deref()
            .map(|l| {
                let host_part = l
                    .split("://")
                    .nth(1)
                    .unwrap_or(l)
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or("");
                let host_only = host_part.rsplit('@').next().unwrap_or(host_part);
                let scheme = l.split("://").next().unwrap_or("");
                let private_note = host_only
                    .trim_matches(['[', ']'])
                    .split(':')
                    .next()
                    .and_then(|h| h.parse::<IpAddr>().ok())
                    .map(|ip| {
                        if ip_forbidden(ip, false) {
                            " to private/reserved IP"
                        } else {
                            ""
                        }
                    })
                    .unwrap_or("");
                format!("{scheme}://{host_only}{private_note}")
            })
            .unwrap_or_else(|| "<no Location>".into());
        return Err(format!(
            "redirect rejected: HTTP {status} -> {dest} (redirects are never followed)"
        ));
    }
    if status != 200 {
        return Err(format!("HTTP {status} (only 200 accepted)"));
    }
    let content_length = content_length.ok_or("response without Content-Length rejected")?;
    if content_length > max_bytes {
        return Err(format!(
            "response Content-Length {content_length} exceeds byte limit {max_bytes}"
        ));
    }
    Ok(ResponseHead { content_length })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_accepts_strict_https() {
        let u =
            parse_url("https://swift.example.eu:8443/v1/container/manifest.json?sig=abc").unwrap();
        assert_eq!(u.host, "swift.example.eu");
        assert_eq!(u.port, 8443);
        assert_eq!(u.base_dir(), "/v1/container/");
        let u = parse_url("https://EXAMPLE.eu").unwrap();
        assert_eq!(u.host, "example.eu");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/");
    }

    #[test]
    fn url_rejects_downgrade_and_smuggling() {
        for bad in [
            "http://example.eu/x",
            "https://user:pass@example.eu/x",
            "https://example.eu/x#frag",
            "https://example.eu\\@evil.example/",
            "https://example.eu:0/x",
            "https://example.eu:99999/x",
            "https://exa mple.eu/x",
            "https://example.eu/%zz",
            "https://.example.eu/x",
            "https://example.eu./x",
            "ftp://example.eu/x",
            "https:///x",
        ] {
            assert!(parse_url(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn ip_classification() {
        let f = |s: &str| ip_forbidden(s.parse().unwrap(), false);
        let t = |s: &str| ip_forbidden(s.parse().unwrap(), true);
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(f(private), "{private} must be forbidden");
        }
        for public in ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(!f(public), "{public} must be allowed");
        }
        // --allow-private-test: loopback only, RFC1918 stays forbidden.
        assert!(!t("127.0.0.1"));
        assert!(!t("::1"));
        assert!(t("10.0.0.1"));
        assert!(t("192.168.1.1"));
        assert!(t("169.254.169.254"));
    }

    #[test]
    fn response_head_strictness() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n";
        assert_eq!(parse_response_head(ok, 10).unwrap().content_length, 3);
        // Redirect to private IP: rejected, named as such.
        let redir =
            b"HTTP/1.1 302 Found\r\nLocation: https://10.0.0.1/admin\r\nContent-Length: 0\r\n\r\n";
        let err = parse_response_head(redir, 10).unwrap_err();
        assert!(
            err.contains("redirect rejected") && err.contains("private"),
            "{err}"
        );
        // Byte limit enforced from the header, before body allocation.
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n";
        assert!(parse_response_head(big, 10)
            .unwrap_err()
            .contains("byte limit"));
        // Chunked / duplicate CL / missing CL / non-200.
        assert!(
            parse_response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 10)
                .is_err()
        );
        assert!(parse_response_head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            10
        )
        .is_err());
        assert!(parse_response_head(b"HTTP/1.1 200 OK\r\n\r\n", 10).is_err());
        assert!(
            parse_response_head(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 10)
                .is_err()
        );
        assert!(parse_response_head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Encoding: gzip\r\n\r\n",
            10
        )
        .is_err());
    }

    #[test]
    fn pem_and_base64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert!(base64_decode("aGVsbG8").is_none());
        assert!(base64_decode("####").is_none());
        let pem = b"-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n";
        assert_eq!(parse_pem_certs(pem).unwrap(), vec![b"hello".to_vec()]);
        assert!(parse_pem_certs(b"no certs here").unwrap().is_empty());
    }

    #[test]
    fn prepare_rejects_unlisted_and_private() {
        let opts = Options {
            allow_hosts: vec!["swift.example.eu".into()],
            ca_pem: None,
            allow_private_test: false,
            timeout: Duration::from_secs(5),
        };
        // Host not allowlisted: rejected before any DNS/connect.
        assert!(prepare("https://evil.example/x", &opts)
            .unwrap_err()
            .contains("allow-host"));
        // Allowlisted private IP literal: SSRF guard fires.
        let opts2 = Options {
            allow_hosts: vec!["10.0.0.1".into()],
            ..opts.clone()
        };
        assert!(prepare("https://10.0.0.1/x", &opts2)
            .unwrap_err()
            .contains("private"));
        // Plain http never reaches prepare's later stages.
        assert!(prepare("http://swift.example.eu/x", &opts).is_err());
    }
}
