//! End-to-end split-CLI proof: real hybrid-signed schema-3 frame
//! (TEST keys) verified by the compiled verifier, staged over
//! real loopback HTTP by compiled `rout-fetch`, activated by
//! compiled `rout-activate` (seccomp socket-deny installed),
//! replay as exact no-op, tampered staged file refused by
//! activate even though fetch staged it, grant create/consume
//! single-use through the verifier CLI. Loopback http is the
//! explicit CI-fixture mode; the production https path shares
//! the same response parser (no external network in CI).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use fips204::traits::{KeyGen, SerDes, Signer as PqSigner};
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn signed_manifest(generation: u64, files: &BTreeMap<String, Vec<u8>>) -> (Vec<u8>, String) {
    let digests: Vec<(&[u8], [u8; 32])> = files
        .iter()
        .map(|(path, data)| (path.as_bytes(), Sha256::digest(data).into()))
        .collect();
    let digest_refs: Vec<(&[u8], &[u8; 32])> = digests
        .iter()
        .map(|(path, digest)| (*path, digest))
        .collect();
    let ed_signing = SigningKey::from_bytes(&[11; 32]);
    let (pq_pub, pq_priv) = fips204::ml_dsa_65::KG::keygen_from_seed(&[13; 32]);
    let pq_pub_bytes: [u8; 1952] = pq_pub.into_bytes();
    let body = rout_manifest_verify::frame::encode_body(
        1,
        generation,
        &[0xbb; 32],
        &[0xcc; 32],
        &digest_refs,
        b"ed-1",
        b"pq-1",
        &ed_signing.verifying_key().to_bytes(),
        &pq_pub_bytes,
    )
    .expect("encode body");
    let mut ed_message = b"rout-manifest-v3".to_vec();
    ed_message.push(0);
    ed_message.extend_from_slice(&body);
    let ed_sig = ed_signing.sign(&ed_message).to_bytes();
    let pq_sig = pq_priv
        .try_sign_with_seed(&[0x5a; 32], &body, b"rout-manifest-v3")
        .expect("test signing");
    let mut pin_hasher = Sha256::new();
    pin_hasher.update(ed_signing.verifying_key().to_bytes());
    pin_hasher.update(pq_pub_bytes);
    let pin = hex(&pin_hasher.finalize());
    let mut frame_bytes = body;
    frame_bytes.extend_from_slice(&ed_sig);
    frame_bytes.extend_from_slice(&pq_sig);
    (frame_bytes, pin)
}

/// Tiny loopback HTTP server: exact content-length responses from
/// a path -> bytes map, 404 otherwise. One thread per connection.
fn serve(routes: BTreeMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let routes = Arc::new(routes);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let routes = Arc::clone(&routes);
            std::thread::spawn(move || {
                let mut req = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            req.extend_from_slice(&chunk[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&req);
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                match routes.get(&path) {
                    Some(body) => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(body);
                    }
                    None => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
                let _ = stream.flush();
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn run(bin: &str, args: &[&str], stdin: &[u8]) -> (bool, String, String) {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(stdin)
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn cli_pull_grant_and_replay_end_to_end() {
    let dir = std::env::temp_dir().join(format!(
        "rout-pull-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).expect("root");
    let root_arg = root.to_str().expect("utf8");

    let files: BTreeMap<String, Vec<u8>> = BTreeMap::from([
        ("scripts/rout-pull.py".to_string(), b"pull-v1".to_vec()),
        ("Caddyfile".to_string(), b"caddy-v1".to_vec()),
    ]);
    let (manifest, pin) = signed_manifest(60, &files);

    // Verifier CLI first (read-only).
    let manifest_path = dir.join("manifest.bin");
    std::fs::write(&manifest_path, &manifest).expect("write manifest");
    let (ok, stdout, _) = run(
        env!("CARGO_BIN_EXE_rout-manifest-verify"),
        &[
            "manifest",
            manifest_path.to_str().expect("utf8"),
            "--pin",
            &pin,
        ],
        b"",
    );
    assert!(
        ok && stdout.starts_with("manifest_ok epoch=1 generation=60"),
        "{stdout}"
    );
    let (ok, _, _) = run(
        env!("CARGO_BIN_EXE_rout-manifest-verify"),
        &[
            "manifest",
            manifest_path.to_str().expect("utf8"),
            "--pin",
            &"0".repeat(64),
        ],
        b"",
    );
    assert!(!ok, "wrong pin must refuse");

    // Stage over loopback HTTP with rout-fetch, then activate
    // with rout-activate. Fetch alone must not create `current`.
    let mut routes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    routes.insert("/manifest.bin".to_string(), manifest.clone());
    for (path, data) in &files {
        routes.insert(format!("/{path}"), data.clone());
    }
    let base = serve(routes);
    let staging = dir.join("staging60");
    std::fs::create_dir_all(&staging).expect("staging");
    let staging_arg = staging.to_str().expect("utf8");
    let stage_args = [
        "stage",
        "--staging",
        staging_arg,
        "--manifest-url",
        &format!("{base}/manifest.bin"),
        "--base-url",
        &base,
        "--pin",
        &pin,
        "--allow-host",
        "127.0.0.1",
        "--allow-loopback-http",
    ];
    let (ok, stdout, stderr) = run(env!("CARGO_BIN_EXE_rout-fetch"), &stage_args, b"");
    assert!(ok, "stage must succeed: {stdout} {stderr}");
    assert!(
        stdout.starts_with("stage_ok epoch=1 generation=60"),
        "{stdout}"
    );
    assert!(!root.join("current").exists(), "fetch must never activate");
    let activate_args = [
        "activate",
        "--root",
        root_arg,
        "--staging",
        staging_arg,
        "--pin",
        &pin,
    ];
    let (ok, stdout, stderr) = run(env!("CARGO_BIN_EXE_rout-activate"), &activate_args, b"");
    assert!(ok, "activate must apply: {stdout} {stderr}");
    assert!(
        stdout.starts_with("activate_ok applied epoch=1 generation=60"),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read(root.join("current/scripts/rout-pull.py")).expect("activated file"),
        b"pull-v1"
    );

    // Exact replay is a no-op, not a re-activation.
    let (ok, stdout, stderr) = run(env!("CARGO_BIN_EXE_rout-activate"), &activate_args, b"");
    assert!(ok, "replay must be no-op ok: {stdout} {stderr}");
    assert!(
        stdout.starts_with("activate_ok already_applied"),
        "{stdout}"
    );

    // Tampered staged file for a newer generation: fetch stages
    // only digest-matching bytes, so tamper after staging --
    // activate must refuse on its own re-verification and
    // current stays at generation 60.
    let files2: BTreeMap<String, Vec<u8>> =
        BTreeMap::from([("Caddyfile".to_string(), b"caddy-v2".to_vec())]);
    let (manifest2, pin2) = signed_manifest(61, &files2);
    assert_eq!(pin, pin2);
    let mut routes2: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    routes2.insert("/manifest.bin".to_string(), manifest2);
    routes2.insert("/Caddyfile".to_string(), b"caddy-v2".to_vec());
    let base2 = serve(routes2);
    let staging2 = dir.join("staging61");
    std::fs::create_dir_all(&staging2).expect("staging2");
    let staging2_arg = staging2.to_str().expect("utf8");
    let (ok, stdout, stderr) = run(
        env!("CARGO_BIN_EXE_rout-fetch"),
        &[
            "stage",
            "--staging",
            staging2_arg,
            "--manifest-url",
            &format!("{base2}/manifest.bin"),
            "--base-url",
            &base2,
            "--pin",
            &pin,
            "--allow-host",
            "127.0.0.1",
            "--allow-loopback-http",
        ],
        b"",
    );
    assert!(ok, "stage 61: {stdout} {stderr}");
    std::fs::write(staging2.join("files/Caddyfile"), b"tampered").expect("tamper staged");
    let (ok, _, _) = run(
        env!("CARGO_BIN_EXE_rout-activate"),
        &[
            "activate",
            "--root",
            root_arg,
            "--staging",
            staging2_arg,
            "--pin",
            &pin,
        ],
        b"",
    );
    assert!(!ok, "tampered staged file must refuse at activate");
    let (ok, stdout, _) = run(
        env!("CARGO_BIN_EXE_rout-activate"),
        &["current", "--root", root_arg],
        b"",
    );
    assert!(
        ok && stdout.starts_with("current_ok generation=60"),
        "{stdout}"
    );

    // Grant create/consume through the CLI: exactly once.
    let object = hex(&Sha256::digest(b"object"));
    let (ok, stdout, stderr) = run(
        env!("CARGO_BIN_EXE_rout-manifest-verify"),
        &[
            "grant-create",
            "--root",
            root_arg,
            "--slot",
            "rout_overlay_internal",
            "--sha256",
            &object,
            "--size",
            "512",
            "--expires-at",
            "2000",
            "--now",
            "1000",
        ],
        b"grant-presented-value\n",
    );
    assert!(ok, "grant-create: {stdout} {stderr}");
    assert!(!stdout.contains("grant-presented-value"));
    let consume_args = [
        "grant-consume",
        "--root",
        root_arg,
        "--method",
        "PUT",
        "--slot",
        "rout_overlay_internal",
        "--sha256",
        &object,
        "--size",
        "512",
        "--now",
        "1000",
    ];
    let (ok, stdout, _) = run(
        env!("CARGO_BIN_EXE_rout-manifest-verify"),
        &consume_args,
        b"grant-presented-value\n",
    );
    assert!(ok && stdout.starts_with("grant_consume_ok"), "{stdout}");
    let (ok, _, _) = run(
        env!("CARGO_BIN_EXE_rout-manifest-verify"),
        &consume_args,
        b"grant-presented-value\n",
    );
    assert!(!ok, "second consume must refuse (anti-replay)");

    let _ = std::fs::remove_dir_all(&dir);
}
