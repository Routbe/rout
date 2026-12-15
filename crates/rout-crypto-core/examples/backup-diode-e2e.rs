//! Backup-diode container E2E (CI only, never production code):
//! drives the production `backup` engine against a real OpenBao
//! Transit (encrypt-only writer token, decrypt-only restore token)
//! and a real VersityGW S3 endpoint with Object Lock COMPLIANCE
//! default retention. Orchestrated by
//! `infra/tests/run-backup-diode-e2e.sh`; all credentials are
//! throwaway container credentials passed via the environment and
//! never printed. Modes: setup-bucket, seal, attack,
//! restore-transit, restore-transit-expect-tamper, restore-shamir.

use rout_crypto_core::backup::{
    chunk_key, manifest_key, restore_object, seal_object, shamir_split, Alg, DekSource, Error,
    GetStore, HybridSigner, HybridVerifier, OsEntropy, PutStore, SealParams, Share, TransitDecrypt,
    TransitEncrypt,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing env {name}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex state"))
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64[(v >> 18) as usize & 63] as char);
        out.push(B64[(v >> 12) as usize & 63] as char);
        out.push(if n > 1 {
            B64[(v >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if n > 2 {
            B64[v as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(text: &str) -> Vec<u8> {
    let mut vals = Vec::new();
    for c in text.bytes() {
        if c == b'=' {
            break;
        }
        let v = B64.iter().position(|&x| x == c).expect("base64") as u32;
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let v = chunk.iter().fold(0u32, |acc, x| (acc << 6) | x) << (6 * (4 - chunk.len()));
        out.push((v >> 16) as u8);
        if chunk.len() > 2 {
            out.push((v >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(v as u8);
        }
    }
    out
}

// Minimal HTTP/1.1 client for the two container endpoints (plain
// HTTP on a CI-only docker network / loopback; production clients
// use mTLS and are a separate activation step).
struct HttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).expect("connect container endpoint");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write request");
    stream.write_all(body).expect("write body");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response headers");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("http status");
    let mut map = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let mut body = raw[split + 4..].to_vec();
    if map
        .get("transfer-encoding")
        .is_some_and(|v| v.contains("chunked"))
    {
        let mut decoded = Vec::new();
        let mut rest = body.as_slice();
        loop {
            let eol = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .expect("chunk size");
            let size = usize::from_str_radix(
                std::str::from_utf8(&rest[..eol])
                    .expect("chunk size utf8")
                    .trim(),
                16,
            )
            .expect("chunk size hex");
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(&rest[eol + 2..eol + 2 + size]);
            rest = &rest[eol + 2 + size + 2..];
        }
        body = decoded;
    }
    HttpResponse {
        status,
        headers: map,
        body,
    }
}

fn json_string(body: &[u8], field: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let needle = format!("\"{field}\":\"");
    let start = text.find(&needle)? + needle.len();
    let end = text[start..].find('"')? + start;
    Some(text[start..end].to_string())
}

// --- OpenBao Transit client (real HTTP API, policy-scoped tokens) ---

struct BaoTransit {
    addr: String,
    token: String,
    key: String,
}

impl BaoTransit {
    fn call(&self, op: &str, payload: String) -> Result<HttpResponse, Error> {
        let resp = http(
            &self.addr,
            "POST",
            &format!("/v1/transit/{op}/{}", self.key),
            &[
                ("X-Vault-Token".into(), self.token.clone()),
                ("Content-Type".into(), "application/json".into()),
            ],
            payload.as_bytes(),
        );
        if resp.status == 200 {
            Ok(resp)
        } else {
            Err(Error::Transit)
        }
    }
}

impl TransitEncrypt for BaoTransit {
    fn wrap(&self, context: &[u8], dek: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let payload = format!(
            "{{\"plaintext\":\"{}\",\"context\":\"{}\"}}",
            b64_encode(dek),
            b64_encode(context)
        );
        let resp = self.call("encrypt", payload)?;
        json_string(&resp.body, "ciphertext")
            .map(String::into_bytes)
            .ok_or(Error::Transit)
    }
}

impl TransitDecrypt for BaoTransit {
    fn unwrap(&self, context: &[u8], wrapped: &[u8]) -> Result<[u8; 32], Error> {
        let payload = format!(
            "{{\"ciphertext\":\"{}\",\"context\":\"{}\"}}",
            String::from_utf8_lossy(wrapped),
            b64_encode(context)
        );
        let resp = self.call("decrypt", payload)?;
        let plain = json_string(&resp.body, "plaintext").ok_or(Error::Transit)?;
        b64_decode(&plain).try_into().map_err(|_| Error::Transit)
    }
}

// --- S3 client (SigV4, path style) against VersityGW ---

struct S3 {
    addr: String,
    bucket: String,
    access: String,
    secret: String,
    date: String, // YYYYMMDDTHHMMSSZ, supplied fresh by the script
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

impl S3 {
    fn request(
        &self,
        method: &str,
        key: &str,
        query: &str,
        extra: &[(String, String)],
        body: &[u8],
    ) -> HttpResponse {
        let path = if key.is_empty() {
            format!("/{}", self.bucket)
        } else {
            format!("/{}/{}", self.bucket, key)
        };
        let payload_hash = hex(&Sha256::digest(body));
        let mut headers: Vec<(String, String)> = vec![
            ("host".into(), self.addr.clone()),
            ("x-amz-content-sha256".into(), payload_hash.clone()),
            ("x-amz-date".into(), self.date.clone()),
        ];
        for (k, v) in extra {
            headers.push((k.to_ascii_lowercase(), v.clone()));
        }
        headers.sort();
        let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_headers: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
        let canonical = format!(
            "{method}\n{path}\n{query}\n{canonical_headers}\n{}\n{payload_hash}",
            signed_headers.join(";")
        );
        let scope = format!("{}/us-east-1/s3/aws4_request", &self.date[..8]);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
            self.date,
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret).as_bytes(),
            &self.date.as_bytes()[..8],
        );
        let k_region = hmac_sha256(&k_date, b"us-east-1");
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex(&hmac_sha256(&k_signing, to_sign.as_bytes()));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={}, Signature={signature}",
            self.access,
            signed_headers.join(";")
        );
        let mut wire: Vec<(String, String)> =
            headers.into_iter().filter(|(k, _)| k != "host").collect();
        wire.push(("Authorization".into(), auth));
        let full_path = if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        };
        http(&self.addr, method, &full_path, &wire, body)
    }
}

impl PutStore for S3 {
    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let resp = self.request(
            "PUT",
            key,
            "",
            &[
                ("If-None-Match".into(), "*".into()),
                // Object Lock PUTs require Content-MD5 or an
                // x-amz-checksum-* header (S3 + VersityGW).
                ("Content-MD5".into(), b64_encode(&md5(bytes))),
            ],
            bytes,
        );
        // 412 = already exists: idempotent only if bytes identical,
        // which content addressing guarantees for chunk/manifest
        // keys; verify by refusing anything that is not 200/412 and
        // letting restore's hash checks judge the stored bytes.
        if resp.status == 200 || resp.status == 412 {
            Ok(())
        } else {
            eprintln!(
                "put_if_absent {key} -> {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            Err(Error::Store)
        }
    }
}

impl GetStore for S3 {
    fn get(&self, key: &str) -> Result<Vec<u8>, Error> {
        let resp = self.request("GET", key, "", &[], &[]);
        if resp.status == 200 {
            Ok(resp.body)
        } else {
            eprintln!(
                "get {key} -> {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            Err(Error::Store)
        }
    }
}

fn s3_from_env() -> S3 {
    S3 {
        addr: env("S3_ADDR"),
        bucket: env("S3_BUCKET"),
        access: env("S3_ACCESS_KEY"),
        secret: env("S3_SECRET_KEY"),
        date: env("S3_DATE"),
    }
}

fn bao_from_env(token_env: &str) -> BaoTransit {
    BaoTransit {
        addr: env("BAO_ADDR"),
        token: env(token_env),
        key: env("BAO_TRANSIT_KEY"),
    }
}

fn state_path() -> String {
    env("STATE_FILE")
}

fn write_state(entries: &BTreeMap<String, String>) {
    let text: String = entries.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(state_path(), text).expect("write state");
}

fn read_state() -> BTreeMap<String, String> {
    std::fs::read_to_string(state_path())
        .expect("read state")
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn plaintext() -> Vec<u8> {
    // 200_000 bytes over 64 KiB chunks: 3 full + short final chunk.
    (0..200_000u32)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect()
}

fn verifier_from_state(state: &BTreeMap<String, String>) -> HybridVerifier {
    HybridVerifier {
        ed: unhex(&state["verifier_ed"]).try_into().expect("ed key"),
        ml: unhex(&state["verifier_ml"]),
    }
}

fn main() {
    assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    let mode = std::env::args().nth(1).expect("mode argument");
    match mode.as_str() {
        "setup-bucket" => {
            let s3 = s3_from_env();
            let resp = s3.request(
                "PUT",
                "",
                "",
                &[("x-amz-bucket-object-lock-enabled".into(), "true".into())],
                &[],
            );
            assert!(
                resp.status == 200 || resp.status == 409,
                "create bucket with object lock: {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            let xml = "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>";
            let resp = s3.request(
                "PUT",
                "",
                "object-lock=",
                &[("Content-MD5".into(), b64_encode(&md5(xml.as_bytes())))],
                xml.as_bytes(),
            );
            assert!(
                resp.status == 200,
                "set COMPLIANCE default retention: {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            let resp = s3.request("GET", "", "object-lock=", &[], &[]);
            let body = String::from_utf8_lossy(&resp.body).to_string();
            assert!(
                resp.status == 200 && body.contains("COMPLIANCE"),
                "object-lock config must read back COMPLIANCE: {} {body}",
                resp.status
            );
            println!("ok bucket_object_lock_compliance");
        }
        "seal" => {
            let s3 = s3_from_env();
            let writer = bao_from_env("BAO_WRITER_TOKEN");
            let mut entropy = OsEntropy;
            use rout_crypto_core::backup::Entropy as _;
            let mut dr_root = [0u8; 32];
            entropy.fill(&mut dr_root).expect("os entropy dr root");
            let shares = shamir_split(&dr_root, 1).expect("shamir split");
            let mut ed_seed = [0u8; 32];
            let mut ml_seed = [0u8; 32];
            entropy.fill(&mut ed_seed).expect("os entropy ed seed");
            entropy.fill(&mut ml_seed).expect("os entropy ml seed");
            let signer = HybridSigner::from_seeds(ed_seed, ml_seed);
            let verifier = signer.verifier();
            let params = SealParams {
                alg: Alg::Aes256GcmSiv,
                chunk_size: 64 * 1024,
                object_id: [0xD1; 16],
                prev_root: None,
                epoch: 1,
                dr_root: &dr_root,
            };
            let manifest =
                seal_object(&plaintext(), &params, &mut OsEntropy, &writer, &signer, &s3)
                    .expect("seal to real Transit + Object Lock store");
            let mut state = BTreeMap::new();
            state.insert("merkle_root".into(), hex(&manifest.merkle_root));
            state.insert("plain_hash".into(), hex(&manifest.plain_hash));
            state.insert("chunk0_key".into(), chunk_key(&manifest.chunks[0].0));
            state.insert("manifest_key".into(), manifest_key(&manifest.merkle_root));
            state.insert("verifier_ed".into(), hex(&verifier.ed));
            state.insert("verifier_ml".into(), hex(&verifier.ml));
            for (i, share) in shares.iter().enumerate() {
                state.insert(format!("share{}", i + 1), hex(&share.encode()));
            }
            write_state(&state);
            println!(
                "ok sealed chunks={} transit_wrap_bytes={}",
                manifest.chunks.len(),
                manifest.transit_wrap.len()
            );
        }
        "attack" => {
            let s3 = s3_from_env();
            let state = read_state();
            let chunk0 = &state["chunk0_key"];
            // Overwrite attempt under put-if-absent semantics.
            let resp = s3.request(
                "PUT",
                chunk0,
                "",
                &[
                    ("If-None-Match".into(), "*".into()),
                    (
                        "Content-MD5".into(),
                        b64_encode(&md5(b"attacker bytes")),
                    ),
                ],
                b"attacker bytes",
            );
            assert!(
                resp.status == 412 || resp.status == 409,
                "overwrite must be refused, got {}",
                resp.status
            );
            println!("ok overwrite_refused status={}", resp.status);
            // Delete of the locked version must be refused by
            // COMPLIANCE retention, even for the bucket owner.
            let head = s3.request("HEAD", chunk0, "", &[], &[]);
            let version = head
                .headers
                .get("x-amz-version-id")
                .cloned()
                .expect("version id on locked object");
            let resp = s3.request("DELETE", chunk0, &format!("versionId={version}"), &[], &[]);
            assert!(
                resp.status == 403,
                "compliance delete must be refused, got {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            println!("ok compliance_delete_refused status=403");
            // Shortening retention must be refused.
            let xml = "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>COMPLIANCE</Mode><RetainUntilDate>2020-01-01T00:00:00.000Z</RetainUntilDate></Retention>";
            let resp = s3.request(
                "PUT",
                chunk0,
                &format!("retention=&versionId={version}"),
                &[("Content-MD5".into(), b64_encode(&md5(xml.as_bytes())))],
                xml.as_bytes(),
            );
            assert!(
                resp.status == 403 || resp.status == 400,
                "retention shortening must be refused, got {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            println!("ok retention_shorten_refused status={}", resp.status);
            // Writer token cannot decrypt; restore token cannot encrypt.
            let writer = bao_from_env("BAO_WRITER_TOKEN");
            assert_eq!(
                writer.unwrap(b"ctx", b"vault:v1:AAAA"),
                Err(Error::Transit),
                "writer token must not decrypt"
            );
            println!("ok writer_cannot_decrypt");
            let restore = bao_from_env("BAO_RESTORE_TOKEN");
            assert_eq!(
                restore.wrap(b"ctx", &[0u8; 32]),
                Err(Error::Transit),
                "restore token must not encrypt"
            );
            println!("ok restore_cannot_encrypt");
        }
        "restore-transit" | "restore-transit-expect-tamper" => {
            let s3 = s3_from_env();
            let state = read_state();
            let root: [u8; 32] = unhex(&state["merkle_root"]).try_into().expect("root");
            let restore = bao_from_env("BAO_RESTORE_TOKEN");
            let result = restore_object(
                &root,
                &s3,
                &verifier_from_state(&state),
                DekSource::Transit(&restore),
            );
            if mode == "restore-transit-expect-tamper" {
                assert_eq!(result, Err(Error::Tampered), "tamper must be detected");
                println!("ok backend_tamper_detected");
            } else {
                let restored = result.expect("restore via Transit");
                assert_eq!(restored, plaintext(), "restored plaintext mismatch");
                println!("ok restore_transit bytes={}", restored.len());
            }
        }
        "restore-shamir" => {
            let s3 = s3_from_env();
            let state = read_state();
            let root: [u8; 32] = unhex(&state["merkle_root"]).try_into().expect("root");
            let share1 = Share::decode(&unhex(&state["share1"])).expect("share1");
            let share3 = Share::decode(&unhex(&state["share3"])).expect("share3");
            // One share alone must never restore.
            let one = restore_object(
                &root,
                &s3,
                &verifier_from_state(&state),
                DekSource::Shamir(std::slice::from_ref(&share1)),
            );
            assert_eq!(one, Err(Error::Shares), "one share must be refused");
            println!("ok one_share_refused");
            let shares = [share1, share3];
            let restored = restore_object(
                &root,
                &s3,
                &verifier_from_state(&state),
                DekSource::Shamir(&shares),
            )
            .expect("restore via 2-of-3 shares");
            assert_eq!(restored, plaintext(), "shamir restored mismatch");
            println!("ok restore_shamir_2of3 bytes={}", restored.len());
        }
        other => panic!("unknown mode {other}"),
    }
}

// Content-MD5 for S3 object-lock/retention XML (protocol checksum,
// not a security primitive; integrity is BLAKE3 + hybrid signatures).
fn md5(data: &[u8]) -> [u8; 16] {
    // RFC 1321 constants, implemented only because S3 requires the
    // header for these two calls and no MD5 crate is in the tree.
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for block in msg.chunks(64) {
        let m: Vec<u32> = block
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().expect("md5 word")))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}
