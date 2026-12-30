//! Line protocol for cross-verification (fake/test secrets only):
//!   SPLIT <k> <n> <secret_hex> <coeff_hex>
//!     -> OK <x>:<y_hex>,...  | ERR <debug>
//!   COMBINE <k> <x>:<y_hex>,...
//!     -> OK <secret_hex>     | ERR <debug>
//!   ENCODE <k> <n> <x> <y_hex>
//!     -> OK <RCS1-...>       | ERR <debug>
//!   DECODE <RCS1-...>
//!     -> OK <k> <n> <x> <y_hex> | ERR <debug>

use std::io::{BufRead, Write};

use rout_core_suite::encoding::{decode_share, encode_share};
use rout_core_suite::shamir::{combine, split, Share};

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn handle(line: &str) -> String {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["SPLIT", k, n, secret, coeff] => {
            let (Ok(k), Ok(n)) = (k.parse::<u8>(), n.parse::<u8>()) else {
                return "ERR parse".into();
            };
            let coeff_vec = if *coeff == "-" { Some(Vec::new()) } else { unhex(coeff) };
            let (Some(secret), Some(coeff)) = (unhex(secret), coeff_vec) else {
                return "ERR hex".into();
            };
            match split(&secret, k, n, &coeff) {
                Ok(shares) => format!(
                    "OK {}",
                    shares
                        .iter()
                        .map(|s| format!("{}:{}", s.x, hex(&s.y)))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                Err(e) => format!("ERR {e:?}"),
            }
        }
        ["COMBINE", k, list] => {
            let Ok(k) = k.parse::<u8>() else {
                return "ERR parse".into();
            };
            let mut shares = Vec::new();
            for item in list.split(',') {
                let Some((x, y)) = item.split_once(':') else {
                    return "ERR share".into();
                };
                let (Ok(x), Some(y)) = (x.parse::<u8>(), unhex(y)) else {
                    return "ERR share".into();
                };
                shares.push(Share { x, y });
            }
            match combine(&shares, k) {
                Ok(secret) => format!("OK {}", hex(&secret)),
                Err(e) => format!("ERR {e:?}"),
            }
        }
        ["ENCODE", k, n, x, y] => {
            let (Ok(k), Ok(n), Ok(x)) =
                (k.parse::<u8>(), n.parse::<u8>(), x.parse::<u8>())
            else {
                return "ERR parse".into();
            };
            let Some(y) = unhex(y) else {
                return "ERR hex".into();
            };
            match encode_share(&Share { x, y }, k, n) {
                Ok(text) => format!("OK {text}"),
                Err(e) => format!("ERR {e:?}"),
            }
        }
        ["DECODE", text] => match decode_share(text) {
            Ok(d) => format!("OK {} {} {} {}", d.k, d.n, d.share.x, hex(&d.share.y)),
            Err(e) => format!("ERR {e:?}"),
        },
        _ => "ERR unknown-command".into(),
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        writeln!(out, "{}", handle(line.trim())).expect("stdout");
        out.flush().expect("flush");
    }
}
