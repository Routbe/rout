//! rout-verify — offline verifier CLI (Tier-Omega reference).
//!
//! Subcommands (exit 0 = PASS, 1 = FAIL/reject, 2 = usage):
//!   rout-verify golden                      CDDL/CBOR golden vectors
//!   rout-verify onion <address>             .onion v3 validation
//!   rout-verify cbor <hex>                  strict deterministic decode
//!   rout-verify http-sig <file> <key-hex>   RFC 9421 ROUT profile
//!   rout-verify poisson <mean> <max> <n>    jitter self-check stats
//!
//! http-sig file format (one per line, `#` comments):
//!   method: POST
//!   authority: id.rout.be
//!   target-uri: <https://id.rout.be>/...
//!   request-target: /...
//!   header content-digest: sha-256=:...:
//!   signature-input: sig1=(...);created=..;...
//!   signature: sig1=:...:
//!   now: 1700000000
//!
//! No network access. Keys are passed as hex for test vectors only;
//! production key handling is host/custody territory, not this CLI.

#![forbid(unsafe_code)]

use rout_omega::{cbor, hash, httpsig, onion, poisson};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, out) = run(&args);
    println!("{out}");
    ExitCode::from(code)
}

fn run(args: &[String]) -> (u8, String) {
    match args.first().map(String::as_str) {
        Some("golden") => match cbor::verify_golden() {
            Ok(n) => (0, format!("PASS golden vectors {n}/{n}")),
            Err(e) => (1, format!("FAIL golden: {e}")),
        },
        Some("onion") => match args.get(1) {
            Some(addr) => match onion::parse_v3(addr) {
                Ok(a) => (
                    0,
                    format!(
                        "PASS onion v3 {}.onion pubkey={}",
                        a.label,
                        hash::hex(&a.pubkey)
                    ),
                ),
                Err(e) => (1, format!("FAIL onion: {e}")),
            },
            None => usage(),
        },
        Some("cbor") => match args.get(1) {
            Some(h) => match hash::unhex(h).and_then(|b| cbor::decode(&b)) {
                Ok(v) => (0, format!("PASS cbor deterministic: {v:?}")),
                Err(e) => (1, format!("FAIL cbor: {e}")),
            },
            None => usage(),
        },
        Some("http-sig") => match (args.get(1), args.get(2)) {
            (Some(file), Some(key_hex)) => http_sig(file, key_hex),
            _ => usage(),
        },
        Some("poisson") => match (args.get(1), args.get(2), args.get(3)) {
            (Some(mean), Some(max), Some(n)) => poisson_check(mean, max, n),
            _ => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> (u8, String) {
    (
        2,
        "usage: rout-verify <golden|onion <addr>|cbor <hex>|http-sig <file> <key-hex>|poisson <mean-s> <max-s> <n>>"
            .into(),
    )
}

fn poisson_check(mean: &str, max: &str, n: &str) -> (u8, String) {
    let (Ok(mean), Ok(max), Ok(n)) = (mean.parse::<f64>(), max.parse::<f64>(), n.parse::<usize>())
    else {
        return usage();
    };
    let policy = poisson::Policy {
        mean_seconds: mean,
        max_seconds: max,
    };
    // Fixed seed: this is a distribution self-check, not production jitter.
    let mut sched = match poisson::Scheduler::new(0x5eed_2026_1230, policy) {
        Ok(s) => s,
        Err(e) => return (1, format!("FAIL poisson policy: {e}")),
    };
    let samples: Vec<f64> = (0..n).map(|_| sched.next_delay().delay_seconds).collect();
    let st = poisson::stats(&samples);
    (
        0,
        format!(
            "PASS poisson n={} mean={:.4} var={:.4} min={:.4} max={:.4} truncated={}/{} analytic_truncation={:.4}",
            st.n,
            st.mean,
            st.variance,
            st.min,
            st.max,
            sched.truncated,
            sched.drawn,
            policy.truncation_probability()
        ),
    )
}

fn http_sig(file: &str, key_hex: &str) -> (u8, String) {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) => return (1, format!("FAIL http-sig: cannot read {file}: {e}")),
    };
    let key = match hash::unhex(key_hex) {
        Ok(k) => k,
        Err(e) => return (1, format!("FAIL http-sig: key hex: {e}")),
    };
    let mut msg = httpsig::Message::default();
    let (mut sig_input, mut sig, mut now) = (None, None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return (1, format!("FAIL http-sig: bad line {line:?}"));
        };
        let value = value.trim().to_string();
        match name.trim() {
            "method" => msg.method = value,
            "authority" => msg.authority = value,
            "target-uri" => msg.target_uri = value,
            "request-target" => msg.request_target = value,
            "signature-input" => sig_input = Some(value),
            "signature" => sig = Some(value),
            "now" => now = value.parse::<i64>().ok(),
            other if other.starts_with("header ") => {
                msg.headers
                    .push((other[7..].trim().to_ascii_lowercase(), value));
            }
            other => return (1, format!("FAIL http-sig: unknown field {other:?}")),
        }
    }
    let (Some(sig_input), Some(sig), Some(now)) = (sig_input, sig, now) else {
        return (
            1,
            "FAIL http-sig: signature-input, signature and now are required".into(),
        );
    };
    match httpsig::verify_hmac(&msg, &sig_input, &sig, &key, now) {
        Ok(input) => (
            0,
            format!(
                "PASS http-sig alg={} keyid={} covered={:?} created={} expires={}",
                input.alg, input.keyid, input.covered, input.created, input.expires
            ),
        ),
        Err(e) => (1, format!("FAIL http-sig: {e}")),
    }
}
