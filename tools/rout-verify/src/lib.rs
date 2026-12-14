//! rout-verify: external, read-only verification for ROUT.
//!
//! Two jobs, both fail-closed:
//! 1. `live` — observe the public/admin surfaces from outside
//!    (DNSSEC/CAA/DANE via DoH, TLS, response headers, admin isolation)
//!    and judge them against the invariants in
//!    `docs/security/COMPLIANCE-GATE.md` and `ADMIN-ISOLATION.md`.
//! 2. `verify-graph` — cryptographically verify an Assurance Graph +
//!    provenance document (schema `rout.assurance-graph/v1`, see
//!    `docs/security/ROUT-VERIFY.md`): structure, acyclicity, digests
//!    and Ed25519 attestations over canonical JSON.
//!
//! An unobserved surface is a failure, never a pass. A check that
//! cannot prove what it claims (for example a TLS leaf seen through a
//! TLS-intercepting proxy) is a warning labelled as such, never a pass.

#![forbid(unsafe_code)]

#[cfg(feature = "full")]
pub mod dns;
#[cfg(feature = "full")]
pub mod graph;
#[cfg(feature = "full")]
pub mod headers;
#[cfg(feature = "full")]
pub mod live;
#[cfg(feature = "full")]
pub mod net;
pub mod x509;

// Check/Report serialize for JSON output in the full CLI; the pure
// core (Kani) builds without serde, so the derives are conditional.
#[cfg(feature = "full")]
use serde::Serialize;

/// One judged invariant. `Warn` is a known, documented gap; it never
/// counts as a pass and is always printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "full", derive(Serialize))]
#[cfg_attr(feature = "full", serde(rename_all = "lowercase"))]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "full", derive(Serialize))]
pub struct Check {
    pub id: String,
    pub status: Status,
    pub detail: String,
}

impl Check {
    pub fn pass(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            status: Status::Pass,
            detail: detail.into(),
        }
    }
    pub fn warn(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            status: Status::Warn,
            detail: detail.into(),
        }
    }
    pub fn fail(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            status: Status::Fail,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "full", derive(Serialize))]
pub struct Report {
    pub tool: &'static str,
    pub schema: &'static str,
    pub verdict: &'static str,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub checks: Vec<Check>,
}

impl Report {
    pub fn new(schema: &'static str, checks: Vec<Check>) -> Self {
        let pass = checks.iter().filter(|c| c.status == Status::Pass).count();
        let warn = checks.iter().filter(|c| c.status == Status::Warn).count();
        let fail = checks.iter().filter(|c| c.status == Status::Fail).count();
        Self {
            tool: "rout-verify",
            schema,
            verdict: if fail == 0 { "pass" } else { "fail" },
            pass,
            warn,
            fail,
            checks,
        }
    }
    /// Fail-closed exit code: 0 only when nothing failed.
    pub fn exit_code(&self) -> i32 {
        if self.fail == 0 {
            0
        } else {
            1
        }
    }
}

/// Lowercase hex encoding (own code, property-tested and Kani-proved).
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict hex decoding: even length, lowercase or uppercase digits,
/// anything else is an error (never a partial decode).
// Error type is &'static str in the pure core on purpose: no
// formatting machinery for the Kani proofs to model.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("odd-length hex");
    }
    fn nibble(c: u8) -> Result<u8, &'static str> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex digit"),
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// A SHA-256 digest as written in the graph schema: exactly 64
/// lowercase hex characters. Uppercase is rejected so two spellings of
/// the same digest can never both verify.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Standard base64 encoding (for proxy auth). Own code.
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Strict base64 decoding (for PEM bundles). Rejects whitespace inside
/// a quantum, bad padding and non-alphabet bytes.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    fn value(c: u8) -> Result<u32, &'static str> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 byte"),
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("base64 length not a multiple of 4");
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = (i + 1) * 4 == bytes.len();
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 0 && (!last || pad > 2 || chunk[4 - pad..].iter().any(|&c| c != b'=')) {
            return Err("bad base64 padding");
        }
        let mut n: u32 = 0;
        for &c in chunk.iter() {
            n = (n << 6) | if c == b'=' { 0 } else { value(c)? };
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// SHA-256 hex digest of `bytes`.
#[cfg(feature = "full")]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex_encode(&Sha256::digest(bytes))
}

/// Current unix time in seconds. A clock before 1970 is an error, not
/// a silently-wrong expiry judgement.
pub fn now_unix() -> Result<i64, String> {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is before 1970".to_string())?;
    i64::try_from(dur.as_secs()).map_err(|_| "system clock out of range".to_string())
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn hex_roundtrip_two_bytes() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let encoded = hex_encode(&[a, b]);
        let decoded = hex_decode(&encoded).expect("own encoding must decode");
        assert!(decoded.len() == 2 && decoded[0] == a && decoded[1] == b);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn hex_decode_never_panics() {
        let bytes: [u8; 6] = kani::any();
        if let Ok(s) = std::str::from_utf8(&bytes) {
            let _ = hex_decode(s);
            let _ = is_sha256_hex(s);
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn base64_roundtrip_three_bytes() {
        let input: [u8; 3] = kani::any();
        let encoded = base64_encode(&input);
        let decoded = base64_decode(&encoded).expect("own encoding must decode");
        assert!(
            decoded.len() == 3
                && decoded[0] == input[0]
                && decoded[1] == input[1]
                && decoded[2] == input[2]
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Deterministic xorshift64* so property tests need no extra dep
    /// and reproduce exactly from the seed in the failure message.
    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        pub fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| (self.next() >> 32) as u8).collect()
        }
    }

    #[test]
    fn hex_and_base64_roundtrip_property() {
        let mut rng = Rng(0x4b_2026_1214);
        for len in 0..=64usize {
            for _ in 0..50 {
                let data = rng.bytes(len);
                assert_eq!(hex_decode(&hex_encode(&data)).unwrap(), data);
                assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
            }
        }
    }

    #[test]
    fn strict_decoders_reject_garbage() {
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        assert!(base64_decode("YQ").is_err());
        assert!(base64_decode("YQ==YQ==").is_err());
        assert!(base64_decode("Y*==").is_err());
        assert!(!is_sha256_hex(&"A".repeat(64)));
        assert!(is_sha256_hex(&"a".repeat(64)));
        assert!(!is_sha256_hex(&"a".repeat(63)));
    }
}
