//! Pinnacle Spoor 2 proof of concept. Three building blocks, all real and
//! tested, none wired to production:
//!
//! 1. [`manifest`] + [`daemon`]: a de-Node static-asset daemon (std::net
//!    only) that refuses to start unless every file on disk matches a
//!    signed integrity manifest (SHA-256 + SRI `sha384-...`), and
//!    re-verifies the hash of every asset immediately before serving it.
//! 2. [`anchor`]: Ed25519-signed profile/link statements whose hashes are
//!    anchored in an RFC 6962 Merkle tree (the same leaf/node domain
//!    separation as `src/lib/transparency/tlog.ts`), with inclusion
//!    proofs and a C2SP signed-note-shaped checkpoint body.
//! 3. [`shamir`]: M-of-N Shamir secret sharing over GF(256) for the
//!    offline hardware root-of-trust ceremony (split a 32-byte root seed
//!    across HSM/FIDO2-held shares; any M reconstruct, M-1 learn nothing
//!    in the information-theoretic sense for a uniform secret).
//!
//! Honest limits: this is a PoC. The daemon speaks plain HTTP/1.1 behind a
//! TLS-terminating edge (no TLS, no HTTP/2/3, no range requests); the
//! Merkle tree is in-memory O(n); Shamir shares here are raw bytes, not
//! yet SLIP-0039 mnemonics or FIDO2/HSM-wrapped envelopes. See
//! `docs/security/PINNACLE-SPOOR2-DE-NODE-SIGNED-LINKS-ROOT-CEREMONY.md`.

#![forbid(unsafe_code)]

pub mod anchor;
pub mod daemon;
pub mod manifest;
pub mod shamir;

use sha2::{Digest, Sha256, Sha384};

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Lowercase hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse lowercase/uppercase hex; `None` on any malformed input.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < b.len() {
        out.push((v(b[i])? << 4) | v(b[i + 1])?);
        i += 2;
    }
    Some(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (SRI / signed-note encoding).
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let mut v = [0u8; 3];
        v[..n].copy_from_slice(chunk);
        let x = ((v[0] as u32) << 16) | ((v[1] as u32) << 8) | v[2] as u32;
        out.push(B64[(x >> 18) as usize & 63] as char);
        out.push(B64[(x >> 12) as usize & 63] as char);
        out.push(if n > 1 {
            B64[(x >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if n > 2 {
            B64[x as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Strict base64 decode (padding required, no whitespace, canonical pad
/// bits enforced by re-encoding comparison at call sites that need it).
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for (i, chunk) in b.chunks(4).enumerate() {
        let last = (i + 1) * 4 == b.len();
        let pad = if last && chunk[3] == b'=' {
            if chunk[2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        if chunk[..4 - pad].contains(&b'=') {
            return None;
        }
        let mut x: u32 = 0;
        for (j, c) in chunk.iter().enumerate() {
            x = (x << 6) | if j < 4 - pad { val(*c)? } else { 0 };
        }
        out.push((x >> 16) as u8);
        if pad < 2 {
            out.push((x >> 8) as u8);
        }
        if pad < 1 {
            out.push(x as u8);
        }
    }
    Some(out)
}

/// SRI integrity value for `data`: `sha384-<base64>` (W3C SRI).
pub fn sri_sha384(data: &[u8]) -> String {
    let mut h = Sha384::new();
    h.update(data);
    format!("sha384-{}", b64_encode(&h.finalize()))
}

/// Constant-time equality for equal-length slices (length itself is not
/// secret here: hashes and signatures have public lengths).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
