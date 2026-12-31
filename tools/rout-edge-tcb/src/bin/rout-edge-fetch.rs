//! rout-edge-fetch CLI parser gate (no sockets in this draft):
//! validates a fetch URL against the pinned allowlist and a
//! response head file. Exit 0 = gate passes, 2 = refused.
//!
//! Track B kernel zero-disk: same sandbox as
//! rout-edge-activate, applied after the head file is in RAM
//! and before any parsing.
#![deny(unsafe_code)]
use rout_edge_tcb::fetch::{parse_fetch_url, parse_response_head};
use std::process::ExitCode;

const ALLOWLIST: &[&str] = &["images.rout.be", "glance.rout.be"];

fn sandbox() -> Result<(), ExitCode> {
    match rout_kernel_sandbox::apply(&rout_kernel_sandbox::Profile::edge_activate()) {
        Ok(report) => {
            eprintln!("rout-edge-fetch sandbox {report}");
            Ok(())
        }
        Err(e) => {
            eprintln!("fetch refused: kernel sandbox: {e}");
            Err(ExitCode::from(2))
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("url") if args.len() == 3 => {
            if let Err(code) = sandbox() {
                return code;
            }
            match parse_fetch_url(&args[2], ALLOWLIST) {
                Ok(u) => {
                    println!("fetch-url ok host={} path={}", u.host, u.path);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fetch-url refused: {}", e.0);
                    ExitCode::from(2)
                }
            }
        }
        Some("head") if args.len() == 3 => {
            let bytes = match std::fs::read(&args[2]) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("head read failed: {e}");
                    return ExitCode::from(2);
                }
            };
            if let Err(code) = sandbox() {
                return code;
            }
            match parse_response_head(&bytes) {
                Ok(h) => {
                    println!(
                        "fetch-head ok status={} content_length={}",
                        h.status, h.content_length
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fetch-head refused: {}", e.0);
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!("usage: rout-edge-fetch url <https-url> | head <file>");
            ExitCode::from(2)
        }
    }
}
