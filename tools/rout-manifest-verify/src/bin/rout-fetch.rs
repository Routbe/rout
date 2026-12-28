//! rout-fetch: unprivileged network-only half of the split pull
//! chain. Fetches and stages bytes; never activates, never flips
//! `current`, never touches anti-replay state or grants. Run it
//! as a dedicated unprivileged user with write access to the
//! staging dir only -- `rout-activate` re-verifies everything.
//!
//!   rout-fetch stage --staging <dir> --manifest-url <url>
//!       --base-url <url> --pin <hex> --allow-host <host>
//!       [--allow-loopback-http]
//!   rout-fetch fetch --url <url> --allow-host <host>
//!       --sha256 <hex> --out <file> [--allow-loopback-http]
//!
//! Exit 0 = ok (one `*_ok` line), 1 = refused, 2 = usage.
//! URL query strings are never printed.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rout_manifest_verify::fetch::Fetcher;
use rout_manifest_verify::pull::{Stager, MAX_FILE_BYTES};
use rout_manifest_verify::{fd, parse_sha256_hex};

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  rout-fetch stage --staging <dir> --manifest-url <url> --base-url <url> \
         --pin <hex> --allow-host <host> [--allow-loopback-http]\n  \
         rout-fetch fetch --url <url> --allow-host <host> --sha256 <hex> --out <file> \
         [--allow-loopback-http]"
    );
    ExitCode::from(2)
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

fn fetcher(args: &[String]) -> Result<Fetcher, ExitCode> {
    let allowed_hosts: Vec<String> = args
        .windows(2)
        .filter(|pair| pair[0] == "--allow-host")
        .map(|pair| pair[1].clone())
        .collect();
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

fn refused(e: rout_manifest_verify::Refused) -> ExitCode {
    eprintln!("{e}");
    ExitCode::from(1)
}

fn run() -> Result<(), ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("stage") => {
            let staging_path = flag(&args, "--staging").ok_or_else(usage)?;
            let manifest_url = flag(&args, "--manifest-url").ok_or_else(usage)?;
            let base_url = flag(&args, "--base-url").ok_or_else(usage)?;
            let pin = parse_sha256_hex(flag(&args, "--pin").ok_or_else(usage)?).map_err(refused)?;
            let staging = fd::open_root(Path::new(staging_path)).map_err(refused)?;
            let fetcher = fetcher(&args)?;
            let staged = Stager {
                fetcher: &fetcher,
                pin,
            }
            .stage(&staging, manifest_url, base_url)
            .map_err(refused)?;
            println!(
                "stage_ok epoch={} generation={} digest={} files={}",
                staged.epoch, staged.generation, staged.digest, staged.files
            );
            Ok(())
        }
        Some("fetch") => {
            let url = flag(&args, "--url").ok_or_else(usage)?;
            let expected = flag(&args, "--sha256").ok_or_else(usage)?;
            parse_sha256_hex(expected).map_err(refused)?;
            let out = PathBuf::from(flag(&args, "--out").ok_or_else(usage)?);
            let fetcher = fetcher(&args)?;
            let data = fetcher.get(url, MAX_FILE_BYTES as usize).map_err(refused)?;
            if fd::sha256_hex(&data) != expected {
                eprintln!("refused: fetched file digest mismatch");
                return Err(ExitCode::from(1));
            }
            let parent = out.parent().filter(|p| !p.as_os_str().is_empty());
            let parent_fd = fd::open_root(parent.unwrap_or(Path::new("."))).map_err(refused)?;
            let name = out.file_name().and_then(|n| n.to_str()).ok_or_else(usage)?;
            fd::write_atomic(&parent_fd, name, &data, &fd::nonce()).map_err(refused)?;
            println!("fetch_ok bytes={} sha256={expected}", data.len());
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
