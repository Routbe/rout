//! CLI: `parser-sandbox <cbor-attestation|svg|pades-pdf>` reads the
//! untrusted bytes from stdin and prints one JSON verdict line.
//! Exit 0 = accept, 2 = reject, 3 = sandbox fault. The process opens
//! no files and no sockets; the systemd unit
//! (infra/host/kernel-sandbox/systemd/rout-parser-sandbox@.service)
//! additionally runs it with PrivateNetwork, an empty capability set
//! and Landlock, so even a host bug has nowhere to go.

#![forbid(unsafe_code)]

use parser_sandbox::{parse, Kind, Verdict};
use std::io::Read;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(kind) = args.get(1).and_then(|a| Kind::from_name(a)) else {
        eprintln!("usage: parser-sandbox <cbor-attestation|svg|pades-pdf> < input");
        return ExitCode::from(3);
    };
    // Read at most cap+1 bytes: an unbounded stdin must not become
    // an unbounded allocation.
    let mut input = Vec::new();
    let cap = (kind.max_bytes() + 1) as u64;
    if std::io::stdin().take(cap).read_to_end(&mut input).is_err() {
        println!("{{\"kind\":\"{}\",\"verdict\":\"fault\"}}", kind.name());
        return ExitCode::from(3);
    }
    match parse(kind, &input) {
        Verdict::Accept => {
            println!(
                "{{\"kind\":\"{}\",\"verdict\":\"accept\",\"bytes\":{}}}",
                kind.name(),
                input.len()
            );
            ExitCode::from(0)
        }
        Verdict::Reject(code) => {
            println!(
                "{{\"kind\":\"{}\",\"verdict\":\"reject\",\"code\":{}}}",
                kind.name(),
                code
            );
            ExitCode::from(2)
        }
        Verdict::TooLarge => {
            println!(
                "{{\"kind\":\"{}\",\"verdict\":\"reject\",\"code\":\"too-large\"}}",
                kind.name()
            );
            ExitCode::from(2)
        }
        Verdict::SandboxFault(why) => {
            // The reason goes to stderr for the operator log; stdout
            // stays a fixed-shape verdict for the caller.
            eprintln!("sandbox fault: {why}");
            println!("{{\"kind\":\"{}\",\"verdict\":\"fault\"}}", kind.name());
            ExitCode::from(3)
        }
    }
}
