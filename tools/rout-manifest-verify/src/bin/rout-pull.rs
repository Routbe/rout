//! rout-pull design-start CLI: fetch + hybrid-verify + anti-replay
//! + atomic activation, grant store.
//!
//! NOT wired into production: no systemd/docker/secrets steps,
//! root is operator-supplied, and `--allow-loopback-http` exists
//! only for CI fixtures. See `--help`-style usage on error.
//!
//! Exit 0 = ok (one `*_ok` line), 1 = refused, 2 = usage.
//! Presented grant values and URL query strings are never printed.
#![forbid(unsafe_code)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rout_manifest_verify::activate;
use rout_manifest_verify::fd;
use rout_manifest_verify::fetch::Fetcher;
use rout_manifest_verify::pull::{PullOutcome, Puller};
use rout_manifest_verify::store::GrantStore;
use rout_manifest_verify::{parse_sha256_hex, verify_manifest, MAX_MANIFEST_BYTES};

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  rout-pull pull --root <dir> --manifest-url <url> --base-url <url> --pin <hex> --allow-host <host> [--allow-loopback-http]\n  \
         rout-pull activate --root <dir> --manifest <file> --source <dir> --pin <hex>\n  \
         rout-pull fetch --url <url> --allow-host <host> --sha256 <hex> --out <file> [--allow-loopback-http]\n  \
         rout-pull grant-create --root <dir> --slot <slot> --sha256 <hex> --size <bytes> --expires-at <unix> --now <unix>\n  \
         rout-pull grant-consume --root <dir> --method PUT --slot <slot> --sha256 <hex> --size <bytes> --now <unix>\n  \
         rout-pull current --root <dir>"
    );
    ExitCode::from(2)
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

fn flags(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
        .collect()
}

fn refused(e: rout_manifest_verify::Refused) -> ExitCode {
    eprintln!("{e}");
    ExitCode::from(1)
}

fn root_fd(args: &[String]) -> Result<std::os::fd::OwnedFd, ExitCode> {
    let root = flag(args, "--root").ok_or_else(usage)?;
    fd::open_root(Path::new(root)).map_err(refused)
}

fn pin(args: &[String]) -> Result<[u8; 32], ExitCode> {
    let value = flag(args, "--pin").ok_or_else(usage)?;
    parse_sha256_hex(value).map_err(refused)
}

fn fetcher(args: &[String]) -> Result<Fetcher, ExitCode> {
    let allowed_hosts = flags(args, "--allow-host");
    if allowed_hosts.is_empty() {
        eprintln!("refused: --allow-host is required");
        return Err(ExitCode::from(2));
    }
    let allow_loopback_http = args.iter().any(|a| a == "--allow-loopback-http");
    if allow_loopback_http {
        eprintln!("warning: loopback http enabled (CI fixture mode)");
    }
    Ok(Fetcher {
        allow_loopback_http,
        allowed_hosts,
    })
}

fn presented_stdin() -> Result<Vec<u8>, ExitCode> {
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
    Ok(presented)
}

fn read_capped(path: &str, cap: usize) -> Result<Vec<u8>, ExitCode> {
    let file = std::fs::File::open(path).map_err(|_| {
        eprintln!("refused: cannot open input file");
        ExitCode::from(1)
    })?;
    let mut buf = Vec::new();
    file.take((cap + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| ExitCode::from(1))?;
    if buf.len() > cap {
        eprintln!("refused: input file too large");
        return Err(ExitCode::from(1));
    }
    Ok(buf)
}

fn run() -> Result<(), ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("pull") => {
            let root = root_fd(&args)?;
            let manifest_url = flag(&args, "--manifest-url").ok_or_else(usage)?;
            let base_url = flag(&args, "--base-url").ok_or_else(usage)?;
            let fetcher = fetcher(&args)?;
            let puller = Puller {
                fetcher: &fetcher,
                pin: pin(&args)?,
            };
            match puller
                .pull(&root, manifest_url, base_url)
                .map_err(refused)?
            {
                PullOutcome::Applied {
                    epoch,
                    generation,
                    digest,
                } => println!(
                    "pull_ok applied epoch={epoch} generation={generation} digest={digest}"
                ),
                PullOutcome::AlreadyApplied {
                    epoch,
                    generation,
                    digest,
                } => println!(
                    "pull_ok already_applied epoch={epoch} generation={generation} digest={digest}"
                ),
            }
            Ok(())
        }
        Some("activate") => {
            let root = root_fd(&args)?;
            let manifest_path = flag(&args, "--manifest").ok_or_else(usage)?;
            let source_path = flag(&args, "--source").ok_or_else(usage)?;
            let json = read_capped(manifest_path, MAX_MANIFEST_BYTES)?;
            let manifest = verify_manifest(&json, &pin(&args)?).map_err(refused)?;
            let source = fd::open_root(Path::new(source_path)).map_err(refused)?;
            activate::activate_dir(&root, &manifest, &source).map_err(refused)?;
            println!(
                "activate_ok epoch={} generation={} digest={}",
                manifest.epoch,
                manifest.generation,
                manifest.digest_hex()
            );
            Ok(())
        }
        Some("fetch") => {
            let url = flag(&args, "--url").ok_or_else(usage)?;
            let expected = flag(&args, "--sha256").ok_or_else(usage)?;
            parse_sha256_hex(expected).map_err(refused)?;
            let out = PathBuf::from(flag(&args, "--out").ok_or_else(usage)?);
            let fetcher = fetcher(&args)?;
            let data = fetcher
                .get(url, rout_manifest_verify::activate::MAX_FILE_BYTES as usize)
                .map_err(refused)?;
            if fd::sha256_hex(&data) != expected {
                eprintln!("refused: fetched file digest mismatch");
                return Err(ExitCode::from(1));
            }
            // Atomic write into the output directory (fd-relative).
            let parent = out.parent().filter(|p| !p.as_os_str().is_empty());
            let parent_fd = fd::open_root(parent.unwrap_or(Path::new("."))).map_err(refused)?;
            let name = out.file_name().and_then(|n| n.to_str()).ok_or_else(usage)?;
            fd::write_atomic(&parent_fd, name, &data, &fd::nonce()).map_err(refused)?;
            println!("fetch_ok bytes={} sha256={expected}", data.len());
            Ok(())
        }
        Some("grant-create") => {
            let root = root_fd(&args)?;
            let slot = flag(&args, "--slot").ok_or_else(usage)?;
            let sha256 = flag(&args, "--sha256").ok_or_else(usage)?;
            let size: u64 = flag(&args, "--size")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let expires_at: i64 = flag(&args, "--expires-at")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let now: i64 = flag(&args, "--now")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let presented = presented_stdin()?;
            let store = GrantStore::open(&root).map_err(refused)?;
            let token_sha256 = store
                .create(&presented, slot, sha256, size, expires_at, now)
                .map_err(refused)?;
            println!("grant_create_ok slot={slot} token_sha256={token_sha256}");
            Ok(())
        }
        Some("grant-consume") => {
            let root = root_fd(&args)?;
            let method = flag(&args, "--method").ok_or_else(usage)?;
            let slot = flag(&args, "--slot").ok_or_else(usage)?;
            let sha256 = flag(&args, "--sha256").ok_or_else(usage)?;
            let size: u64 = flag(&args, "--size")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let now: i64 = flag(&args, "--now")
                .and_then(|v| v.parse().ok())
                .ok_or_else(usage)?;
            let presented = presented_stdin()?;
            let store = GrantStore::open(&root).map_err(refused)?;
            store
                .consume(&presented, method, slot, sha256, size, now)
                .map_err(refused)?;
            println!("grant_consume_ok slot={slot} size={size}");
            Ok(())
        }
        Some("current") => {
            let root = root_fd(&args)?;
            match activate::current(&root).map_err(refused)? {
                Some((generation, digest)) => {
                    println!("current_ok generation={generation} digest={digest}")
                }
                None => println!("current_ok generation=none"),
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
