//! rout-verify CLI. Exit codes, fail-closed:
//! 0 = no failed checks, 1 = at least one FAIL, 2 = usage/IO error
//! before judgement. JSON on stdout with `--json`; human lines
//! otherwise. Warnings always print; they never count as passes.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use rout_verify::graph::verify_graph;
use rout_verify::live::{run_live, LiveConfig};
use rout_verify::net::Transport;
use rout_verify::{Check, Report, Status};

const USAGE: &str = "\
rout-verify — external read-only verification for ROUT

USAGE:
  rout-verify live [--json] [--public-host rout.be] [--admin-host rout.dlp.li]
                   [--doh-host cloudflare-dns.com] [--alias-host <host>]
                   [--proxy http://[user:pass@]host:port] [--ca-bundle <pem>]
  rout-verify verify-graph <file.json> [--json]
                   [--trusted-key <ed25519-pubkey-hex>]... [--allow-untrusted]

ENVIRONMENT:
  HTTPS_PROXY / https_proxy   CONNECT proxy when --proxy is absent
  SSL_CERT_FILE               extra CA bundle when --ca-bundle is absent
                              (labels TLS leaf checks not-origin-proof)

EXIT CODES: 0 no failures, 1 failures present, 2 usage/IO error.
Read-only: only DNS-over-HTTPS queries and HTTPS GETs are made.
";

fn print_report(report: &Report, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).expect("report serializes")
        );
    } else {
        for check in &report.checks {
            let mark = match check.status {
                Status::Pass => "PASS",
                Status::Warn => "WARN",
                Status::Fail => "FAIL",
            };
            println!("{mark} {} — {}", check.id, check.detail);
        }
        println!(
            "verdict={} pass={} warn={} fail={}",
            report.verdict, report.pass, report.warn, report.fail
        );
    }
}

struct Args {
    json: bool,
    values: Vec<(String, String)>,
    flags: Vec<String>,
    positional: Vec<String>,
}

fn parse_args(raw: &[String]) -> Result<Args, String> {
    let mut args = Args {
        json: false,
        values: Vec::new(),
        flags: Vec::new(),
        positional: Vec::new(),
    };
    let mut i = 0;
    while i < raw.len() {
        let arg = &raw[i];
        match arg.as_str() {
            "--json" => args.json = true,
            "--allow-untrusted" => args.flags.push(arg.clone()),
            "--public-host" | "--admin-host" | "--doh-host" | "--alias-host" | "--proxy"
            | "--ca-bundle" | "--trusted-key" => {
                let value = raw
                    .get(i + 1)
                    .ok_or_else(|| format!("{arg} needs a value"))?;
                args.values.push((arg.clone(), value.clone()));
                i += 1;
            }
            other if other.starts_with("--") => return Err(format!("unknown option {other}")),
            other => args.positional.push(other.to_string()),
        }
        i += 1;
    }
    Ok(args)
}

impl Args {
    fn value(&self, name: &str) -> Option<String> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
    fn all_values(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect()
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.contains('.')
}

fn run() -> Result<i32, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = raw.first().cloned() else {
        eprint!("{USAGE}");
        return Ok(2);
    };
    if command == "--help" || command == "-h" || command == "help" {
        print!("{USAGE}");
        return Ok(0);
    }
    let args = parse_args(&raw[1..])?;

    match command.as_str() {
        "live" => {
            let proxy = args
                .value("--proxy")
                .or_else(|| std::env::var("HTTPS_PROXY").ok())
                .or_else(|| std::env::var("https_proxy").ok())
                .filter(|p| !p.is_empty());
            let ca_bundle = args
                .value("--ca-bundle")
                .or_else(|| std::env::var("SSL_CERT_FILE").ok())
                .filter(|p| !p.is_empty());
            let mut config = LiveConfig {
                transport: Transport { proxy, ca_bundle },
                ..LiveConfig::default()
            };
            if let Some(host) = args.value("--public-host") {
                config.public_host = host;
            }
            if let Some(host) = args.value("--admin-host") {
                config.admin_host = host;
            }
            if let Some(host) = args.value("--doh-host") {
                config.doh_host = host;
            }
            config.alias_host = args.value("--alias-host");
            for host in [&config.public_host, &config.admin_host, &config.doh_host] {
                if !valid_host(host) {
                    return Err(format!("invalid host {host:?}"));
                }
            }
            if let Some(alias) = &config.alias_host {
                if !valid_host(alias) {
                    return Err(format!("invalid alias host {alias:?}"));
                }
            }
            let checks = run_live(&config);
            let report = Report::new("rout-verify/live/v1", checks);
            print_report(&report, args.json);
            Ok(report.exit_code())
        }
        "verify-graph" => {
            let Some(path) = args.positional.first() else {
                return Err("verify-graph needs a file path".to_string());
            };
            let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            let document: serde_json::Value = match serde_json::from_str(&text) {
                Ok(document) => document,
                Err(e) => {
                    // Unparseable input is a failed verification,
                    // reported in-band so JSON consumers see it.
                    let report = Report::new(
                        "rout-verify/graph/v1",
                        vec![Check::fail("graph:parse", format!("{path}: {e}"))],
                    );
                    print_report(&report, args.json);
                    return Ok(1);
                }
            };
            let trusted = args.all_values("--trusted-key");
            for key in &trusted {
                if rout_verify::hex_decode(key).map(|b| b.len()) != Ok(32) {
                    return Err(format!("--trusted-key {key:?} is not 32-byte hex"));
                }
            }
            let allow_untrusted = args.flags.iter().any(|f| f == "--allow-untrusted");
            let checks = verify_graph(&document, &trusted, allow_untrusted);
            let report = Report::new("rout-verify/graph/v1", checks);
            print_report(&report, args.json);
            Ok(report.exit_code())
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("rout-verify: {e}");
            ExitCode::from(2)
        }
    }
}
