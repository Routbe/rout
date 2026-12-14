//! Read-only HTTPS transport: one GET per connection, no redirects
//! followed, response capped. Direct or through an HTTP CONNECT proxy
//! (`--proxy` / `HTTPS_PROXY`). Proxy credentials are used for the
//! CONNECT request only and are never printed, logged or put in JSON.
//!
//! TLS is rustls with webpki roots by default. `--ca-bundle` (or the
//! conventional `SSL_CERT_FILE`) adds extra roots — needed inside
//! sandboxes whose egress proxy intercepts TLS — and flips
//! `custom_ca` on, so callers must label leaf observations as
//! not-origin-proof instead of passing them.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE: usize = 512 * 1024;
const MAX_PROXY_HEAD: usize = 16 * 1024;

#[derive(Debug, Clone, Default)]
pub struct Transport {
    /// `http://[user:pass@]host:port`
    pub proxy: Option<String>,
    /// Extra PEM CA bundle path.
    pub ca_bundle: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub version: String,
    pub cipher: String,
    pub alpn: Option<String>,
    pub leaf_der: Vec<u8>,
    /// True when extra CA roots were trusted: the leaf may describe
    /// an intercepting proxy, not the origin.
    pub custom_ca: bool,
    pub via_proxy: bool,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    /// Lowercased header names, values in arrival order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub tls: TlsInfo,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<String> {
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect();
        if values.is_empty() {
            None
        } else {
            Some(values.join(", "))
        }
    }
}

struct ProxyAddr {
    host: String,
    port: u16,
    auth: Option<String>, // user:pass, never logged
}

fn parse_proxy(raw: &str) -> Result<ProxyAddr, String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| "proxy must be an http:// URL".to_string())?;
    let rest = rest.trim_end_matches('/');
    let (auth, hostport) = match rest.rsplit_once('@') {
        Some((auth, hostport)) => (Some(auth.to_string()), hostport),
        None => (None, rest),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((host, port)) => (
            host.to_string(),
            port.parse::<u16>()
                .map_err(|_| "bad proxy port".to_string())?,
        ),
        None => (hostport.to_string(), 3128),
    };
    if host.is_empty() {
        return Err("empty proxy host".to_string());
    }
    Ok(ProxyAddr { host, port, auth })
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut last_err = String::new();
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(TIMEOUT)).ok();
                stream.set_write_timeout(Some(TIMEOUT)).ok();
                return Ok(stream);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("connect {host}:{port}: {last_err}"))
}

fn connect_via_proxy(proxy: &ProxyAddr, host: &str, port: u16) -> Result<TcpStream, String> {
    let mut stream = connect_tcp(&proxy.host, proxy.port)?;
    let mut request = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: close\r\n"
    );
    if let Some(auth) = &proxy.auth {
        request.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            crate::base64_encode(auth.as_bytes())
        ));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("proxy CONNECT write: {e}"))?;

    // Read the proxy response head byte-wise until CRLFCRLF so no
    // tunneled TLS bytes are consumed.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_PROXY_HEAD {
            return Err("proxy response head too large".to_string());
        }
        let n = stream
            .read(&mut byte)
            .map_err(|e| format!("proxy CONNECT read: {e}"))?;
        if n == 0 {
            return Err("proxy closed during CONNECT".to_string());
        }
        head.push(byte[0]);
    }
    let head_text = String::from_utf8_lossy(&head);
    let status_line = head_text.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("bad proxy status line: {status_line:?}"))?;
    if code != 200 {
        return Err(format!("proxy CONNECT refused with HTTP {code}"));
    }
    Ok(stream)
}

fn pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut certs = Vec::new();
    let mut current: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            current = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            let body = current.take().ok_or("PEM END without BEGIN")?;
            certs.push(crate::base64_decode(&body).map_err(|e| e.to_string())?);
        } else if let Some(body) = current.as_mut() {
            body.push_str(line);
        }
    }
    if current.is_some() {
        return Err("unterminated PEM certificate".to_string());
    }
    if certs.is_empty() {
        return Err("no certificates in CA bundle".to_string());
    }
    Ok(certs)
}

fn tls_config(ca_bundle: &Option<String>) -> Result<(Arc<rustls::ClientConfig>, bool), String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut custom_ca = false;
    if let Some(path) = ca_bundle {
        let pem =
            std::fs::read_to_string(path).map_err(|e| format!("read CA bundle {path}: {e}"))?;
        for der in pem_certificates(&pem)? {
            roots
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|e| format!("add CA from bundle: {e}"))?;
        }
        custom_ca = true;
    }
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(config), custom_ca))
}

/// Parse an HTTP/1.1 response head + body. Pure and total: malformed
/// input is `Err`. Chunked transfer-encoding is decoded; the caller
/// never sends Accept-Encoding, so identity bodies are expected and a
/// gzip body would fail the content checks closed rather than pass.
pub type ParsedResponse = (u16, Vec<(String, String)>, Vec<u8>);

pub fn parse_http_response(raw: &[u8]) -> Result<ParsedResponse, String> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("response head not terminated")?;
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| "response head not UTF-8")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("empty response")?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or("bad status line")?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unexpected HTTP version {version:?}"));
    }
    let status: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or("bad status code")?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or("malformed header line")?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err("malformed header name".to_string());
        }
        headers.push((name, value.trim().to_string()));
    }
    let body_raw = &raw[head_end + 4..];
    let chunked = headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        body_raw[..len.min(body_raw.len())].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok((status, headers, body))
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut cur = raw;
    loop {
        let line_end = cur
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("unterminated chunk size")?;
        let size_text = std::str::from_utf8(&cur[..line_end]).map_err(|_| "bad chunk size")?;
        let size_hex = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| "bad chunk size")?;
        cur = &cur[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if cur.len() < size + 2 {
            return Err("chunk overruns body".to_string());
        }
        out.extend_from_slice(&cur[..size]);
        if &cur[size..size + 2] != b"\r\n" {
            return Err("chunk not CRLF terminated".to_string());
        }
        cur = &cur[size + 2..];
        if out.len() > MAX_RESPONSE {
            return Err("decoded body too large".to_string());
        }
    }
}

/// Is this a complete HTTP response (head + full body)? Servers and
/// proxies keep connections alive despite `Connection: close`, so
/// waiting for EOF would stall every probe until the read timeout.
/// Completeness is judged from Content-Length / chunked terminator;
/// a response with neither is complete only at EOF (returns false).
pub fn response_complete(raw: &[u8]) -> bool {
    let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&raw[..head_end]) else {
        return false;
    };
    let body = &raw[head_end + 4..];
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = value.trim().parse().ok(),
                "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
                _ => {}
            }
        }
    }
    if chunked {
        // Terminal zero chunk, with or without trailers.
        return body.windows(5).any(|w| w == b"\r\n0\r\n") || body.starts_with(b"0\r\n");
    }
    match content_length {
        Some(len) => body.len() >= len,
        None => false,
    }
}

impl Transport {
    /// One HTTPS GET. `host_header` may differ from the TLS SNI host
    /// (alias/421 probe); normally they are the same.
    pub fn get(
        &self,
        host: &str,
        path: &str,
        host_header: Option<&str>,
        accept: &str,
    ) -> Result<HttpResponse, String> {
        let (config, custom_ca) = tls_config(&self.ca_bundle)?;
        let (tcp, via_proxy) = match &self.proxy {
            Some(raw) => (connect_via_proxy(&parse_proxy(raw)?, host, 443)?, true),
            None => (connect_tcp(host, 443)?, false),
        };
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS server name {host:?}"))?;
        let conn = rustls::ClientConnection::new(config, server_name)
            .map_err(|e| format!("TLS setup: {e}"))?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);

        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rout-verify/0.1\r\nAccept: {accept}\r\nConnection: close\r\n\r\n",
            host_header.unwrap_or(host)
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("HTTPS write to {host}: {e}"))?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            if response_complete(&raw) {
                break;
            }
            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                // Head is in but the body is close-delimited (no
                // Content-Length, not chunked — typical for 302s):
                // a short idle timeout ends the probe instead of
                // stalling on a keep-alive connection.
                stream
                    .sock
                    .set_read_timeout(Some(Duration::from_millis(1500)))
                    .ok();
            }
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > MAX_RESPONSE {
                        return Err(format!("response from {host} exceeds {MAX_RESPONSE} bytes"));
                    }
                }
                // A close_notify-less close after a complete head is
                // common; judge what arrived, fail closed if the
                // head is incomplete (parse_http_response errors).
                Err(_) if raw.windows(4).any(|w| w == b"\r\n\r\n") => break,
                Err(e) => return Err(format!("HTTPS read from {host}: {e}")),
            }
        }

        let tls = {
            let conn = &stream.conn;
            let leaf_der = conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|cert| cert.as_ref().to_vec())
                .ok_or_else(|| format!("no peer certificate from {host}"))?;
            TlsInfo {
                version: format!("{:?}", conn.protocol_version().ok_or("no TLS version")?),
                cipher: format!(
                    "{:?}",
                    conn.negotiated_cipher_suite()
                        .ok_or("no TLS cipher suite")?
                        .suite()
                ),
                alpn: conn
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned()),
                leaf_der,
                custom_ca,
                via_proxy,
            }
        };
        let (status, headers, body) = parse_http_response(&raw)?;
        Ok(HttpResponse {
            status,
            headers,
            body,
            tls,
        })
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn http_parse_never_panics() {
        let input: [u8; 16] = kani::any();
        let _ = parse_http_response(&input);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Rng;

    #[test]
    fn parses_response_and_chunked_body() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: /auth/sign-in\r\nX-Robots-Tag: noindex\r\nContent-Length: 0\r\n\r\n";
        let (status, headers, body) = parse_http_response(raw).unwrap();
        assert_eq!(status, 302);
        assert_eq!(headers[0], ("location".into(), "/auth/sign-in".into()));
        assert!(body.is_empty());

        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (_, _, body) = parse_http_response(raw).unwrap();
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn http_parse_is_total_on_random_bytes() {
        let mut rng = Rng(0xbeef_2026);
        for _ in 0..2000 {
            let len = (rng.next() % 300) as usize;
            let _ = parse_http_response(&rng.bytes(len));
        }
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n").is_err());
        assert!(parse_http_response(b"garbage").is_err());
    }

    #[test]
    fn response_complete_judges_body_not_eof() {
        assert!(response_complete(
            b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        ));
        assert!(!response_complete(b"HTTP/1.1 200 OK\r\n\r\nhello"));
    }

    #[test]
    fn proxy_parse_keeps_auth_out_of_host() {
        let p = parse_proxy("http://user:pass@proxy.example:3128").unwrap();
        assert_eq!(p.host, "proxy.example");
        assert_eq!(p.port, 3128);
        assert!(parse_proxy("https://proxy.example").is_err());
    }
}
