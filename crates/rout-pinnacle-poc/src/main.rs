//! PoC binary. Subcommands:
//!
//! - `manifest <dir> <release>` — print a canonical asset manifest for a
//!   directory tree (build-pipeline side; signing happens with the
//!   release key outside this PoC binary).
//! - `verify <dir> <manifest-file>` — fail-closed verification of a tree
//!   against a manifest (exit 1 on any mismatch).
//! - `serve <dir> <manifest-file> <addr>` — verify, then serve. Refuses
//!   to bind if verification fails.
//! - `demo` — end-to-end anchor + Shamir demonstration with TEST ONLY
//!   keys derived from fixed seeds. Never use these keys anywhere real.

#![forbid(unsafe_code)]

use rout_pinnacle_poc::anchor::{AnchorKind, MerkleLog, SignedStatement};
use rout_pinnacle_poc::daemon::Daemon;
use rout_pinnacle_poc::manifest::Manifest;
use rout_pinnacle_poc::{hex, sha256, shamir};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::Path;

fn collect(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> std::io::Result<()> {
    for item in std::fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        if item.file_type()?.is_dir() {
            collect(root, &path, out)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, std::fs::read(&path)?);
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let result: Result<(), String> = match cmd {
        "manifest" => (|| {
            let dir = Path::new(args.get(2).ok_or("usage: manifest <dir> <release>")?);
            let release = args.get(3).ok_or("usage: manifest <dir> <release>")?;
            let mut assets = BTreeMap::new();
            collect(dir, dir, &mut assets).map_err(|e| e.to_string())?;
            let m = Manifest::build(release, &assets).map_err(|e| e.to_string())?;
            print!("{}", m.to_canonical());
            Ok(())
        })(),
        "verify" | "serve" => {
            (|| {
                let dir = Path::new(
                    args.get(2)
                        .ok_or("usage: verify|serve <dir> <manifest> [addr]")?,
                );
                let manifest_path = args
                    .get(3)
                    .ok_or("usage: verify|serve <dir> <manifest> [addr]")?;
                let text = std::fs::read_to_string(manifest_path).map_err(|e| e.to_string())?;
                let manifest = Manifest::parse(&text).map_err(|e| e.to_string())?;
                manifest.verify_dir(dir).map_err(|e| e.to_string())?;
                eprintln!(
                    "manifest verified: release {} ({} assets)",
                    manifest.release,
                    manifest.entries.len()
                );
                if cmd == "serve" {
                    let addr = args.get(4).map(String::as_str).unwrap_or("127.0.0.1:8080");
                    let listener = TcpListener::bind(addr).map_err(|e| e.to_string())?;
                    eprintln!("serving verified assets on {addr} (plain HTTP; TLS terminates at the edge)");
                    Daemon {
                        root: dir.to_path_buf(),
                        manifest,
                    }
                    .serve(listener)
                    .map_err(|e| e.to_string())?;
                }
                Ok(())
            })()
        }
        "demo" => demo(),
        _ => Err("usage: rout-pinnacle-poc <manifest|verify|serve|demo> ...".into()),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn demo() -> Result<(), String> {
    use ed25519_dalek::SigningKey;
    // TEST ONLY keys: fixed seeds, public knowledge, zero value.
    let profile_key = SigningKey::from_bytes(&[9u8; 32]);
    let log_key = SigningKey::from_bytes(&[11u8; 32]);

    let mut log = MerkleLog::new();
    let mut prev = [0u8; 32];
    for seq in 1..=3u64 {
        let stmt = SignedStatement {
            kind: AnchorKind::Profile,
            handle_hash: sha256(b"jona"),
            content_hash: sha256(format!("profile-v{seq}").as_bytes()),
            seq,
            prev_hash: prev,
        };
        let sig = stmt.sign(&profile_key);
        assert!(stmt.verify(&profile_key.verifying_key(), &sig));
        prev = stmt.statement_hash();
        let idx = log.append(&stmt.log_entry());
        println!(
            "anchored profile seq={seq} at log index {idx}, statement {}",
            hex(&prev)
        );
    }
    let (body, sig) = log.sign_checkpoint("rout.be/log", &log_key);
    println!(
        "checkpoint body:\n{body}signature: {}",
        hex(&sig.to_bytes())
    );

    // M-of-N root split demo (3-of-5), coefficients fixed for the demo.
    let root_seed = sha256(b"TEST ONLY root seed - never a real root");
    let coeffs: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let shares = shamir::split(&root_seed, 3, 5, &coeffs).map_err(|e| e.to_string())?;
    println!(
        "split root seed into {} shares (3-of-5); share x-coords: {:?}",
        shares.len(),
        shares.iter().map(|s| s.x).collect::<Vec<_>>()
    );
    let recovered = shamir::combine_checked(&shares[1..4], 3).map_err(|e| e.to_string())?;
    assert_eq!(recovered, root_seed.to_vec());
    println!("reconstructed from shares 2,3,4: match = true");
    Ok(())
}
