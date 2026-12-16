//! De-Node static daemon core: std::net only, no framework, no async.
//!
//! Security posture (PoC scope, see the Spoor 2 design doc):
//! - Startup is fail-closed: the caller must verify the signed manifest
//!   and the full directory before binding (see `main.rs`); the daemon
//!   additionally re-hashes every asset immediately before serving it, so
//!   post-startup tampering on disk yields 500, never tampered bytes.
//! - Only GET/HEAD; only paths present in the manifest are servable
//!   (allowlist, not blocklist); no percent-decoding, no query handling,
//!   no directory listing, no range requests.
//! - Hardening headers on every response; `Cache-Control: immutable`
//!   only for content-hashed asset names is a deployment decision, so
//!   the PoC sends `no-cache` plus a strong ETag (the manifest SHA-256).
//! - Plain HTTP: TLS terminates at the edge (Caddy/Envoy). Binding this
//!   directly to a public interface would be a deployment bug.

use crate::manifest::Manifest;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

pub struct Daemon {
    pub root: PathBuf,
    pub manifest: Manifest,
}

const MAX_REQUEST_BYTES: usize = 8192;

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn respond(
    stream: &mut TcpStream,
    status: &str,
    headers: &[(&str, String)],
    body: &[u8],
    head_only: bool,
) {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    out.push_str("Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n");
    out.push_str("X-Content-Type-Options: nosniff\r\n");
    out.push_str("Referrer-Policy: no-referrer\r\n");
    out.push_str("Cross-Origin-Resource-Policy: same-origin\r\n");
    out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    out.push_str("Connection: close\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes());
    if !head_only {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

impl Daemon {
    /// Handle one connection. Returns the HTTP status code sent (for tests
    /// and logging; no request data is logged by design).
    pub fn handle(&self, stream: &mut TcpStream) -> u16 {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = vec![0u8; MAX_REQUEST_BYTES];
        let mut filled = 0usize;
        // Read until end of headers or cap; bodies are never accepted.
        loop {
            match stream.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => {
                    filled += n;
                    if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n")
                        || filled == MAX_REQUEST_BYTES
                    {
                        break;
                    }
                }
                Err(_) => return 400,
            }
        }
        let text = match std::str::from_utf8(&buf[..filled]) {
            Ok(t) => t,
            Err(_) => {
                respond(stream, "400 Bad Request", &[], b"bad request", false);
                return 400;
            }
        };
        let mut parts = text.split_whitespace();
        let (method, raw_path, version) = match (parts.next(), parts.next(), parts.next()) {
            (Some(m), Some(p), Some(v)) => (m, p, v),
            _ => {
                respond(stream, "400 Bad Request", &[], b"bad request", false);
                return 400;
            }
        };
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            respond(stream, "400 Bad Request", &[], b"bad request", false);
            return 400;
        }
        let head_only = match method {
            "GET" => false,
            "HEAD" => true,
            _ => {
                respond(
                    stream,
                    "405 Method Not Allowed",
                    &[("Allow", "GET, HEAD".into())],
                    b"method not allowed",
                    false,
                );
                return 405;
            }
        };
        // Path must be a plain absolute path naming a manifest entry.
        // Query strings, fragments and percent-encoding are rejected, not
        // interpreted: hashed asset URLs need none of them.
        let path = match raw_path.strip_prefix('/') {
            Some(p) if !p.contains(['?', '#', '%']) => p,
            _ => {
                respond(stream, "400 Bad Request", &[], b"bad request", head_only);
                return 400;
            }
        };
        let path = if path.is_empty() { "index.html" } else { path };
        if !self.manifest.entries.contains_key(path) {
            respond(stream, "404 Not Found", &[], b"not found", head_only);
            return 404;
        }
        let bytes = match std::fs::read(self.root.join(path)) {
            Ok(b) => b,
            Err(_) => {
                respond(
                    stream,
                    "500 Internal Server Error",
                    &[],
                    b"integrity failure",
                    head_only,
                );
                return 500;
            }
        };
        // Re-verify immediately before serving: bytes that no longer match
        // the signed manifest are never served.
        let entry = match self.manifest.verify_asset(path, &bytes) {
            Ok(e) => e.clone(),
            Err(_) => {
                respond(
                    stream,
                    "500 Internal Server Error",
                    &[],
                    b"integrity failure",
                    head_only,
                );
                return 500;
            }
        };
        let etag = format!("\"sha256:{}\"", crate::hex(&entry.sha256));
        if text.lines().any(|l| {
            l.to_ascii_lowercase().starts_with("if-none-match:")
                && l.split_once(':').is_some_and(|(_, v)| v.trim() == etag)
        }) {
            respond(
                stream,
                "304 Not Modified",
                &[("ETag", etag)],
                b"",
                head_only,
            );
            return 304;
        }
        respond(
            stream,
            "200 OK",
            &[
                ("Content-Type", content_type(path).into()),
                ("ETag", etag),
                ("Cache-Control", "no-cache".into()),
                ("X-Rout-Release", self.manifest.release.clone()),
                ("X-Rout-Sri", entry.sri.clone()),
            ],
            &bytes,
            head_only,
        );
        200
    }

    /// Accept loop (blocking). One thread per connection; connection
    /// limiting / slow-loris defence belongs to the edge in this design
    /// and is an explicit PoC gap, not a hidden one.
    pub fn serve(&self, listener: TcpListener) -> std::io::Result<()> {
        for stream in listener.incoming() {
            let mut stream = stream?;
            // PoC: sequential handling keeps the proof simple and race-free.
            // Production step (milestone D2): bounded thread pool + limits.
            self.handle(&mut stream);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn setup() -> (Daemon, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rout-poc-daemon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        let assets = BTreeMap::from([
            ("index.html".to_string(), b"<html>rout</html>".to_vec()),
            ("assets/app.js".to_string(), b"console.log(1)".to_vec()),
        ]);
        for (p, b) in &assets {
            std::fs::write(dir.join(p), b).unwrap();
        }
        let manifest = Manifest::build("r-test", &assets).unwrap();
        manifest.verify_dir(&dir).unwrap();
        (
            Daemon {
                root: dir.clone(),
                manifest,
            },
            dir,
        )
    }

    fn request(daemon: &Daemon, raw: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let raw = raw.to_string();
        let client = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        });
        let (mut stream, _) = listener.accept().unwrap();
        daemon.handle(&mut stream);
        drop(stream);
        client.join().unwrap()
    }

    #[test]
    fn serves_verified_asset_with_headers() {
        let (daemon, dir) = setup();
        let resp = request(&daemon, "GET /assets/app.js HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("console.log(1)"));
        assert!(resp.contains("X-Content-Type-Options: nosniff"));
        assert!(resp.contains("X-Rout-Sri: sha384-"));
        let resp = request(&daemon, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(!resp.contains("<html>rout</html>"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_methods_and_unknown_paths() {
        let (daemon, dir) = setup();
        for (raw, want) in [
            ("GET /../etc/passwd HTTP/1.1\r\n\r\n", "404"),
            ("GET /%2e%2e/etc/passwd HTTP/1.1\r\n\r\n", "400"),
            ("GET /assets/app.js?v=1 HTTP/1.1\r\n\r\n", "400"),
            ("POST /index.html HTTP/1.1\r\n\r\n", "405"),
            ("GET /missing.js HTTP/1.1\r\n\r\n", "404"),
        ] {
            let resp = request(&daemon, raw);
            assert!(
                resp.starts_with(&format!("HTTP/1.1 {want}")),
                "{raw} -> {resp}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampering_after_startup_is_never_served() {
        let (daemon, dir) = setup();
        std::fs::write(dir.join("assets/app.js"), b"evil()........").unwrap();
        let resp = request(&daemon, "GET /assets/app.js HTTP/1.1\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 500"), "{resp}");
        assert!(!resp.contains("evil"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
