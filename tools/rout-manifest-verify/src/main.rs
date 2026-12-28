//! Verifier + grant-store CLI over `rout_manifest_verify`.
//! Verifies manifests read-only; grant-create/consume mutate only
//! the grant store under `--root`. Never fetches or activates:
//! those are `rout-fetch` / `rout-activate` (split TCB).
//!
//!   rout-manifest-verify manifest <file> --pin <epoch-key-sha256-hex>
//!   rout-manifest-verify chain <prev> <next> --pin <epoch-key-sha256-hex>
//!   rout-manifest-verify grant <record.bin> --method PUT \
//!       --slot <slot> --sha256 <hex> --size <bytes> --now <unix>
//!   rout-manifest-verify grant-create --root <dir> --slot <slot> \
//!       --sha256 <hex> --size <bytes> --expires-at <unix> --now <unix>
//!   rout-manifest-verify grant-consume --root <dir> --method PUT \
//!       --slot <slot> --sha256 <hex> --size <bytes> --now <unix>
//!       (presented grant value is read from stdin, never argv,
//!        so it cannot leak through the process list)
//!
//! Exit 0 = verified (one `*_ok` line), 1 = refused, 2 = usage.
#![forbid(unsafe_code)]

use std::io::Read;
use std::process::ExitCode;

use rout_manifest_verify::store::GrantStore;
use rout_manifest_verify::{
    fd, parse_sha256_hex, validate_upload_grant, verify_epoch_advance, verify_manifest,
    MAX_GRANT_RECORD_BYTES, MAX_MANIFEST_BYTES,
};

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  rout-manifest-verify manifest <file> --pin <hex>\n  \
         rout-manifest-verify chain <prev> <next> --pin <hex>\n  \
         rout-manifest-verify grant <record.bin> --method PUT --slot <slot> \
         --sha256 <hex> --size <bytes> --now <unix>  (presented value on stdin)\n  \
         rout-manifest-verify grant-create --root <dir> --slot <slot> --sha256 <hex> \
         --size <bytes> --expires-at <unix> --now <unix>\n  \
         rout-manifest-verify grant-consume --root <dir> --method PUT --slot <slot> \
         --sha256 <hex> --size <bytes> --now <unix>"
    );
    ExitCode::from(2)
}

fn read_capped(path: &str, cap: usize) -> Result<Vec<u8>, ExitCode> {
    let file = std::fs::File::open(path).map_err(|_| {
        eprintln!("refused: cannot open input file");
        ExitCode::from(1)
    })?;
    let mut buf = Vec::new();
    file.take((cap + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| {
            eprintln!("refused: cannot read input file");
            ExitCode::from(1)
        })?;
    if buf.len() > cap {
        eprintln!("refused: input file too large");
        return Err(ExitCode::from(1));
    }
    Ok(buf)
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

fn pin(args: &[String]) -> Result<[u8; 32], ExitCode> {
    let value = flag(args, "--pin").ok_or_else(usage)?;
    parse_sha256_hex(value).map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(1)
    })
}

fn run() -> Result<(), ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("manifest") => {
            let path = args.get(1).ok_or_else(usage)?;
            let json = read_capped(path, MAX_MANIFEST_BYTES)?;
            let verified = verify_manifest(&json, &pin(&args)?).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })?;
            println!(
                "manifest_ok epoch={} generation={} digest={} files={}",
                verified.epoch,
                verified.generation,
                verified.digest_hex(),
                verified.files.len()
            );
            Ok(())
        }
        Some("chain") => {
            let prev_path = args.get(1).ok_or_else(usage)?;
            let next_path = args.get(2).ok_or_else(usage)?;
            let prev = read_capped(prev_path, MAX_MANIFEST_BYTES)?;
            let next = read_capped(next_path, MAX_MANIFEST_BYTES)?;
            let verified = verify_epoch_advance(&prev, &next, &pin(&args)?).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })?;
            println!(
                "chain_ok epoch={} generation={} digest={} files={}",
                verified.epoch,
                verified.generation,
                verified.digest_hex(),
                verified.files.len()
            );
            Ok(())
        }
        Some("grant") => {
            let path = args.get(1).ok_or_else(usage)?;
            let record = read_capped(path, MAX_GRANT_RECORD_BYTES)?;
            let method = flag(&args, "--method").ok_or_else(usage)?;
            let slot = flag(&args, "--slot").ok_or_else(usage)?;
            let sha256 = flag(&args, "--sha256").ok_or_else(usage)?;
            let size: u64 = flag(&args, "--size")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let now: i64 = flag(&args, "--now")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let mut presented = Vec::new();
            std::io::stdin()
                .take(4096)
                .read_to_end(&mut presented)
                .map_err(|_| ExitCode::from(1))?;
            if presented.last() == Some(&b'\n') {
                presented.pop();
                if presented.last() == Some(&b'\r') {
                    presented.pop();
                }
            }
            validate_upload_grant(&record, &presented, method, slot, sha256, size, now).map_err(
                |e| {
                    eprintln!("{e}");
                    ExitCode::from(1)
                },
            )?;
            println!("grant_ok slot={slot} size={size}");
            Ok(())
        }
        Some("grant-create") | Some("grant-consume") => {
            let root_path = flag(&args, "--root").ok_or_else(usage)?;
            let slot = flag(&args, "--slot").ok_or_else(usage)?;
            let sha256 = flag(&args, "--sha256").ok_or_else(usage)?;
            let size: u64 = flag(&args, "--size")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let now: i64 = flag(&args, "--now")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let mut presented = Vec::new();
            std::io::stdin()
                .take(4096)
                .read_to_end(&mut presented)
                .map_err(|_| ExitCode::from(1))?;
            if presented.last() == Some(&b'\n') {
                presented.pop();
                if presented.last() == Some(&b'\r') {
                    presented.pop();
                }
            }
            let root = fd::open_root(std::path::Path::new(root_path)).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })?;
            let store = GrantStore::open(&root).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })?;
            if args.first().map(String::as_str) == Some("grant-create") {
                let expires_at: i64 = flag(&args, "--expires-at")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(usage)?;
                let token_sha256 = store
                    .create(&presented, slot, sha256, size, expires_at, now)
                    .map_err(|e| {
                        eprintln!("{e}");
                        ExitCode::from(1)
                    })?;
                println!("grant_create_ok slot={slot} token_sha256={token_sha256}");
            } else {
                let method = flag(&args, "--method").ok_or_else(usage)?;
                store
                    .consume(&presented, method, slot, sha256, size, now)
                    .map_err(|e| {
                        eprintln!("{e}");
                        ExitCode::from(1)
                    })?;
                println!("grant_consume_ok slot={slot} size={size}");
            }
            Ok(())
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}
