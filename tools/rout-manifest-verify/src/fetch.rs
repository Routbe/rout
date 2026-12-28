//! HTTPS fetch for the pull chain: one GET per connection, no
//! redirects, capped body, exact content-length.
//!
//! Strictness that matters for a deploy agent:
//! - `https://` only, port 443 only, no userinfo, no fragment, no
//!   percent-encoded or uppercase host, no control/space/backslash
//!   anywhere. The query string (presigned URLs) is sent but never
//!   logged or echoed in errors.
//! - TLS via rustls (ring) with webpki roots, SNI = host, ALPN
//!   `http/1.1`. Certificate verification is never optional and
//!   there is no custom-CA knob in this crate.
//! - Response must be `200` with exactly one `content-length`,
//!   no `transfer-encoding`, no `content-encoding` other than
//!   identity, header block capped, body capped and length-exact
//!   (a short or long body refuses, not truncates).
//! - Loopback `http://` exists only behind an explicit
//!   `allow_loopback_http` flag for CI fixtures and refuses any
//!   non-loopback host; the CLI prints a warning when it is used.
//!   Production callers never set it.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use crate::{refuse, Refused};

pub const MAX_FETCH_BYTES: usize = 64 << 20;
const MAX_HEAD_BYTES: usize = 64 << 10;
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path + optional query, exactly as sent in the request line.
    pub path_and_query: String,
}

pub fn parse_url(raw: &str, allow_loopback_http: bool) -> Result<Url, Refused> {
    if raw.is_empty()
        || raw.len() > 8192
        || raw
            .chars()
            .any(|c| c.is_control() || c == ' ' || c == '\\' || c == '#')
    {
        return Err(refuse("url is malformed"));
    }
    let (https, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        if !allow_loopback_http {
            return Err(refuse("url must be https"));
        }
        (false, rest)
    } else {
        return Err(refuse("url must be https"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(refuse("url authority is malformed"));
    }
    let (host, port) = parse_authority(authority, https)?;
    if https && port != 443 {
        return Err(refuse("https port must be 443"));
    }
    if !https && !is_loopback_host(&host) {
        return Err(refuse("http is loopback-only in test mode"));
    }
    if !path.starts_with('/') {
        return Err(refuse("url path is malformed"));
    }
    Ok(Url {
        https,
        host,
        port,
        path_and_query: path.to_string(),
    })
}

fn parse_authority(authority: &str, https: bool) -> Result<(String, u16), Refused> {
    // IPv6 literal: [addr] or [addr]:port
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or(refuse("url authority is malformed"))?;
        let ip: IpAddr = addr.parse().map_err(|_| refuse("url host is malformed"))?;
        if !matches!(ip, IpAddr::V6(_)) {
            return Err(refuse("url host is malformed"));
        }
        let port = match tail {
            "" => {
                if https {
                    443
                } else {
                    80
                }
            }
            _ => tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .ok_or(refuse("url port is malformed"))?,
        };
        return Ok((addr.to_string(), port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .map_err(|_| refuse("url port is malformed"))?,
        ),
        None => (authority, if https { 443 } else { 80 }),
    };
    // DNS name or IPv4 literal, lowercase ASCII only: a host that
    // needs case folding or IDNA is refused rather than normalized
    // differently by TLS, DNS and the allowlist check.
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(refuse("url host is malformed"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(refuse("url host is malformed"));
        }
    }
    Ok((host.to_string(), port))
}

fn is_loopback_host(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

pub struct Fetcher {
    pub allow_loopback_http: bool,
    /// Exact host allowlist; empty means any https host. The pull
    /// CLI requires an explicit allowlist for manifest/file fetches
    /// so a compromised manifest URL cannot redirect the agent to
    /// an arbitrary host (redirects are refused regardless).
    pub allowed_hosts: Vec<String>,
}

impl Fetcher {
    pub fn production(allowed_hosts: Vec<String>) -> Self {
        Fetcher {
            allow_loopback_http: false,
            allowed_hosts,
        }
    }

    pub fn get(&self, raw_url: &str, cap: usize) -> Result<Vec<u8>, Refused> {
        if cap == 0 || cap > MAX_FETCH_BYTES {
            return Err(refuse("fetch cap out of bounds"));
        }
        let url = parse_url(raw_url, self.allow_loopback_http)?;
        if !self.allowed_hosts.is_empty() && !self.allowed_hosts.iter().any(|h| h == &url.host) {
            return Err(refuse("fetch host is not allowlisted"));
        }
        let tcp = connect_tcp(&url.host, url.port)?;
        let host_header = if url.host.contains(':') {
            format!("[{}]", url.host)
        } else {
            url.host.clone()
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rout-pull\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            url.path_and_query, host_header
        );
        if url.https {
            let mut stream = tls_stream(tcp, &url.host)?;
            stream
                .write_all(request.as_bytes())
                .map_err(|_| refuse("fetch write failed"))?;
            read_response(&mut stream, cap)
        } else {
            let mut stream = tcp;
            stream
                .write_all(request.as_bytes())
                .map_err(|_| refuse("fetch write failed"))?;
            read_response(&mut stream, cap)
        }
    }
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, Refused> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| refuse("fetch dns resolution failed"))?
        .collect();
    if addrs.is_empty() {
        return Err(refuse("fetch dns resolution failed"));
    }
    // Try every resolved address (v4 and v6); a broken family must
    // not hang the pull. Each attempt is timeout-bounded.
    let mut last = refuse("fetch connect failed");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(TIMEOUT));
                let _ = stream.set_write_timeout(Some(TIMEOUT));
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(_) => last = refuse("fetch connect failed"),
        }
    }
    Err(last)
}

fn tls_stream(
    tcp: TcpStream,
    host: &str,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, Refused> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| refuse("fetch tls server name invalid"))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|_| refuse("fetch tls setup failed"))?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

fn read_response(stream: &mut impl Read, cap: usize) -> Result<Vec<u8>, Refused> {
    // Read the head byte-bounded first so a hostile server cannot
    // make us buffer unbounded headers before the cap applies.
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(refuse("fetch response head too large"));
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|_| refuse("fetch read failed"))?;
        if n == 0 {
            return Err(refuse("fetch response truncated"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEAD_BYTES + cap + 1 {
            return Err(refuse("fetch response too large"));
        }
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(refuse("fetch response head too large"));
    }
    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| refuse("fetch response head is not utf8"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(refuse("fetch response malformed"))?;
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts.next().unwrap_or("");
    let status: u16 = status_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(refuse("fetch response malformed"))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(refuse("fetch response malformed"));
    }
    if status != 200 {
        // Redirects included: a 3xx is a refusal, never followed.
        return Err(refuse("fetch status is not 200"));
    }
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(refuse("fetch response header malformed"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(refuse("fetch duplicate content-length"));
                }
                content_length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| refuse("fetch content-length malformed"))?,
                );
            }
            "transfer-encoding" => {
                return Err(refuse("fetch transfer-encoding refused"));
            }
            "content-encoding" if !value.eq_ignore_ascii_case("identity") => {
                return Err(refuse("fetch content-encoding refused"));
            }
            _ => {}
        }
    }
    let length = content_length.ok_or(refuse("fetch content-length missing"))?;
    if length > cap {
        return Err(refuse("fetch response too large"));
    }
    let mut body: Vec<u8> = buf.split_off(head_end);
    if body.len() > length {
        return Err(refuse("fetch body longer than content-length"));
    }
    while body.len() < length {
        let want = (length - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..want])
            .map_err(|_| refuse("fetch read failed"))?;
        if n == 0 {
            return Err(refuse("fetch body truncated"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    // Exactly length bytes: one more byte on the wire is a
    // smuggling-shaped response and refuses.
    let mut extra = [0u8; 1];
    match stream.read(&mut extra) {
        Ok(0) => Ok(body),
        Ok(_) => Err(refuse("fetch body longer than content-length")),
        Err(_) => Err(refuse("fetch read failed")),
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn serve_once(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 4096];
                let _ = stream.read(&mut req);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        format!("http://127.0.0.1:{port}/manifest.json")
    }

    fn loopback_fetcher() -> Fetcher {
        Fetcher {
            allow_loopback_http: true,
            allowed_hosts: vec!["127.0.0.1".to_string()],
        }
    }

    #[test]
    fn url_policy() {
        assert!(parse_url("https://raw.githubusercontent.com/x/y", false).is_ok());
        assert!(parse_url("https://s3.pub2.infomaniak.cloud/o?sig=abc", false).is_ok());
        for bad in [
            "http://raw.githubusercontent.com/x",
            "https://user@raw.githubusercontent.com/x",
            "https://raw.githubusercontent.com:8443/x",
            "https://RAW.githubusercontent.com/x",
            "https://raw.githubusercontent.com/x#frag",
            "https://raw.githubusercontent.com\\x",
            "ftp://raw.githubusercontent.com/x",
            "https:///x",
            "https://-bad.example/x",
        ] {
            assert!(parse_url(bad, false).is_err(), "{bad}");
        }
        // Loopback http only in explicit test mode, only loopback.
        assert!(parse_url("http://127.0.0.1:8080/x", true).is_ok());
        assert!(parse_url("http://example.com/x", true).is_err());
        assert!(parse_url("http://127.0.0.1:8080/x", false).is_err());
    }

    #[test]
    fn fetch_loopback_exact_and_negatives() {
        let body = b"hello-manifest";
        let ok = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut response = ok.into_bytes();
        response.extend_from_slice(body);
        let url = serve_once(response);
        assert_eq!(loopback_fetcher().get(&url, 1024).expect("fetch ok"), body);

        for response in [
            // Redirect: refused, never followed.
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
            // Chunked: refused (exact length required).
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec(),
            // Truncated body.
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".to_vec(),
            // Longer than declared.
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhello".to_vec(),
            // Missing length.
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello".to_vec(),
            // Duplicate length.
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
            // Encoded body.
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Encoding: gzip\r\n\r\nhello".to_vec(),
            // 404.
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ] {
            let url = serve_once(response);
            assert!(loopback_fetcher().get(&url, 1024).is_err());
        }

        // Cap enforced.
        let url = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec());
        assert!(loopback_fetcher().get(&url, 4).is_err());
        // Host allowlist enforced.
        let url = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec());
        let fetcher = Fetcher {
            allow_loopback_http: true,
            allowed_hosts: vec!["example.com".to_string()],
        };
        assert!(fetcher.get(&url, 1024).is_err());
    }
}
