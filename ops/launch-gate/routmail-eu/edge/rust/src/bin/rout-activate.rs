//! ROUT / Delplanche — rout-activate: atomic symlink flip staging->current
//! under Landlock+seccomp with NO network syscalls in the filter at all.

use rout_edge_sandbox::{activate, apply, run_probe, Error, Policy, Profile};
use std::path::PathBuf;
use std::process::ExitCode;

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() -> ExitCode {
    if std::env::args().any(|a| a == "--selftest-probe") {
        let allowed = PathBuf::from(arg("--allowed").unwrap_or_else(|| "/tmp".into()));
        let policy = Policy {
            read_paths: vec![allowed.clone()],
            write_paths: vec![allowed],
            profile: Profile::Activate,
        };
        let outside_read =
            PathBuf::from(arg("--outside-read").unwrap_or_else(|| "/etc/passwd".into()));
        let outside_write =
            PathBuf::from(arg("--outside-write").unwrap_or_else(|| "/etc/rout-probe".into()));
        return ExitCode::from(run_probe(&policy, &outside_read, &outside_write) as u8);
    }

    let (staging, current) = match (arg("--staging"), arg("--current")) {
        (Some(s), Some(c)) => (PathBuf::from(s), PathBuf::from(c)),
        _ => {
            eprintln!("usage: rout-activate --staging <dir> --current <symlink>");
            return ExitCode::from(2);
        }
    };
    let parent = match current.parent() {
        Some(p) => p.to_path_buf(),
        None => {
            eprintln!("rout-activate: current has no parent");
            return ExitCode::from(2);
        }
    };
    let policy = Policy {
        read_paths: vec![parent.clone()],
        write_paths: vec![parent],
        profile: Profile::Activate,
    };
    if let Err(e) = apply(&policy) {
        eprintln!("rout-activate sandbox: {e}");
        return ExitCode::from(if matches!(e, Error::Blocked(_)) { 3 } else { 1 });
    }
    match activate(&staging, &current) {
        Ok(()) => {
            println!("rout-activate: current -> {}", staging.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rout-activate: {e}");
            ExitCode::from(1)
        }
    }
}
