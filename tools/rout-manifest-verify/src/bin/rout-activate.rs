//! rout-activate: networkless activation half of the split pull
//! chain. Seccomp socket-deny is installed before anything is
//! parsed; this binary links no rustls/ring/HTTP (feature
//! `activate` only, CI-asserted on its dependency graph).
//!
//!   rout-activate activate --root <dir> --staging <dir> --pin <hex>
//!   rout-activate current --root <dir>
//!
//! Exit 0 = ok (one `*_ok` line), 1 = refused, 2 = usage.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use rout_manifest_verify::activate::{self, ActivateOutcome};
use rout_manifest_verify::{fd, parse_sha256_hex, sandbox};

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  rout-activate activate --root <dir> --staging <dir> --pin <hex>\n  \
         rout-activate current --root <dir>"
    );
    ExitCode::from(2)
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

fn run() -> Result<(), ExitCode> {
    // First action, before argv/files: deny every socket syscall.
    // Fail-closed: no filter, no activation.
    sandbox::deny_sockets().map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(1)
    })?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root_path = flag(&args, "--root").ok_or_else(usage)?;
    let root = fd::open_root(Path::new(root_path)).map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(1)
    })?;
    match args.first().map(String::as_str) {
        Some("activate") => {
            let staging_path = flag(&args, "--staging").ok_or_else(usage)?;
            let pin = parse_sha256_hex(flag(&args, "--pin").ok_or_else(usage)?).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })?;
            let staging = fd::open_root(Path::new(staging_path)).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })?;
            match activate::activate_staged(&root, &staging, &pin).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })? {
                ActivateOutcome::Applied {
                    epoch,
                    generation,
                    digest,
                } => println!(
                    "activate_ok applied epoch={epoch} generation={generation} digest={digest}"
                ),
                ActivateOutcome::AlreadyApplied {
                    epoch,
                    generation,
                    digest,
                } => println!(
                    "activate_ok already_applied epoch={epoch} generation={generation} digest={digest}"
                ),
            }
            Ok(())
        }
        Some("current") => {
            match activate::current(&root).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(1)
            })? {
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
