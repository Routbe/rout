//! Checksummed human encoding for Shamir shares: what a person
//! writes on paper / reads over the phone, designed so a typo is
//! detected before it can poison a reconstruction.
//!
//! Format: `RCS1-XXXX-XXXX-...` — Crockford base32 (alphabet
//! excludes I, L, O, U to avoid visual confusion), grouped in 4s,
//! over the binary payload
//! `version(1) || k(1) || n(1) || x(1) || y_len(2 BE) || y ||
//!  checksum(4)` where the checksum is the first 4 bytes of
//! SHA-256 over a domain separator and all preceding payload bytes.
//! A single-character typo therefore passes undetected with
//! probability at most 2^-32 (plus the structural checks below).
//!
//! Decoding is strict-canonical, deliberately not forgiving:
//! - only the canonical alphabet (the Crockford aliases O->0, I/L->1
//!   are rejected, not mapped: silently mapping a mistyped character
//!   would turn a detectable typo into a different valid share);
//! - lowercase is accepted (case carries no information);
//! - group separators must be exactly where the encoder puts them;
//! - non-zero trailing padding bits are rejected;
//! - version/k/n/x/length are range-checked before the checksum is
//!   compared (constant-time compare via `subtle`).

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::shamir::{Share, MAX_SECRET_LEN};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const DOMAIN: &[u8] = b"ROUT-CORE-SUITE/share/v1";
const VERSION: u8 = 1;
pub const PREFIX: &str = "RCS1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadPrefix,
    BadCharacter,
    BadGrouping,
    BadLength,
    BadVersion,
    BadThreshold,
    /// Checksum mismatch: a typo (or corruption) was detected.
    ChecksumMismatch,
}

fn checksum(payload: &[u8]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(payload);
    let out = h.finalize();
    [out[0], out[1], out[2], out[3]]
}

fn encode_base32(data: &[u8]) -> String {
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn decode_base32(s: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in s {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'H' => c - b'A' + 10,
            b'J' | b'K' => c - b'J' + 18,
            b'M' | b'N' => c - b'M' + 20,
            b'P'..=b'T' => c - b'P' + 22,
            b'V'..=b'Z' => c - b'V' + 27,
            _ => return Err(Error::BadCharacter),
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Canonical form: leftover bits must be zero padding, and the
    // character count must be one the encoder can produce
    // (no dangling single character carrying < 8 bits of payload
    // beyond a byte boundary the encoder would not emit).
    if bits >= 5 || (acc & ((1u32 << bits) - 1)) != 0 {
        return Err(Error::BadLength);
    }
    Ok(out)
}

/// Encode one share for human custody. `k`/`n` are embedded so a
/// share found years later still says what threshold it belongs to.
pub fn encode_share(share: &Share, k: u8, n: u8) -> Result<String, Error> {
    if k == 0 || n == 0 || k > n || share.x == 0 || share.x > n {
        return Err(Error::BadThreshold);
    }
    if share.y.is_empty() || share.y.len() > MAX_SECRET_LEN {
        return Err(Error::BadLength);
    }
    let mut payload = Vec::with_capacity(6 + share.y.len() + 4);
    payload.push(VERSION);
    payload.push(k);
    payload.push(n);
    payload.push(share.x);
    payload.extend_from_slice(&(share.y.len() as u16).to_be_bytes());
    payload.extend_from_slice(&share.y);
    let c = checksum(&payload);
    payload.extend_from_slice(&c);
    let body = encode_base32(&payload);
    let mut out = String::from(PREFIX);
    for (i, ch) in body.chars().enumerate() {
        if i % 4 == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    Ok(out)
}

/// A decoded share plus the threshold it declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedShare {
    pub share: Share,
    pub k: u8,
    pub n: u8,
}

pub fn decode_share(text: &str) -> Result<DecodedShare, Error> {
    let upper: String = text.chars().map(|c| c.to_ascii_uppercase()).collect();
    let body = upper
        .strip_prefix(PREFIX)
        .and_then(|r| r.strip_prefix('-'))
        .ok_or(Error::BadPrefix)?;
    // Grouping must be canonical: groups of 4, last group 1..=4,
    // no empty group, no leading/trailing separator.
    let mut chars = Vec::with_capacity(body.len());
    for (gi, group) in body.split('-').enumerate() {
        if group.is_empty() || group.len() > 4 {
            return Err(Error::BadGrouping);
        }
        if group.len() < 4 && body.split('-').count() != gi + 1 {
            return Err(Error::BadGrouping);
        }
        chars.extend_from_slice(group.as_bytes());
    }
    let payload = decode_base32(&chars)?;
    if payload.len() < 6 + 1 + 4 {
        return Err(Error::BadLength);
    }
    let (data, given) = payload.split_at(payload.len() - 4);
    if data[0] != VERSION {
        return Err(Error::BadVersion);
    }
    let (k, n, x) = (data[1], data[2], data[3]);
    let y_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    if k == 0 || n == 0 || k > n || x == 0 || x > n {
        return Err(Error::BadThreshold);
    }
    if y_len == 0 || y_len > MAX_SECRET_LEN || data.len() != 6 + y_len {
        return Err(Error::BadLength);
    }
    let expect = checksum(data);
    if expect.ct_eq(given).unwrap_u8() != 1 {
        return Err(Error::ChecksumMismatch);
    }
    Ok(DecodedShare {
        share: Share {
            x,
            y: data[6..].to_vec(),
        },
        k,
        n,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::split;

    fn sample() -> (Vec<Share>, Vec<String>) {
        let secret = [0x42u8; 32];
        let rand: Vec<u8> = (0..64).map(|i| i as u8 ^ 0x5a).collect();
        let shares = split(&secret, 3, 5, &rand).unwrap();
        let texts = shares
            .iter()
            .map(|s| encode_share(s, 3, 5).unwrap())
            .collect();
        (shares, texts)
    }

    #[test]
    fn roundtrip_and_lowercase() {
        let (shares, texts) = sample();
        for (s, t) in shares.iter().zip(texts.iter()) {
            assert!(t.starts_with("RCS1-"));
            let d = decode_share(t).unwrap();
            assert_eq!(&d.share, s);
            assert_eq!((d.k, d.n), (3, 5));
            let lower = t.to_lowercase();
            assert_eq!(decode_share(&lower).unwrap().share, *s);
        }
    }

    #[test]
    fn every_single_character_typo_is_detected() {
        // Exhaustive over positions of one share text: replace each
        // body character with every other alphabet character and
        // require rejection. This is the typo-detection proof, not
        // a sample.
        let (_, texts) = sample();
        let text = &texts[0];
        let bytes: Vec<u8> = text.bytes().collect();
        let mut checked = 0usize;
        for pos in 5..bytes.len() {
            if bytes[pos] == b'-' {
                continue;
            }
            for &alt in ALPHABET.iter() {
                if alt == bytes[pos] {
                    continue;
                }
                let mut mutated = bytes.clone();
                mutated[pos] = alt;
                let s = core::str::from_utf8(&mutated).unwrap();
                assert!(
                    decode_share(s).is_err(),
                    "typo at {pos} -> {} undetected",
                    alt as char
                );
                checked += 1;
            }
        }
        assert!(checked > 2000);
    }

    #[test]
    fn aliases_and_grouping_rejected() {
        let (_, texts) = sample();
        let t = &texts[0];
        // 'O'/'I'/'L'/'U' are not in the alphabet: rejected, not mapped.
        for bad in ['O', 'I', 'L', 'U'] {
            let mut m: Vec<u8> = t.bytes().collect();
            m[5] = bad as u8;
            assert_eq!(
                decode_share(core::str::from_utf8(&m).unwrap()),
                Err(Error::BadCharacter)
            );
        }
        assert_eq!(decode_share("RCS2-AAAA"), Err(Error::BadPrefix));
        assert_eq!(decode_share("RCS1-AAA-AAAA"), Err(Error::BadGrouping));
        assert_eq!(decode_share("RCS1-AAAA-"), Err(Error::BadGrouping));
        assert_eq!(decode_share("RCS1-AAAAA"), Err(Error::BadGrouping));
    }

    #[test]
    fn transposition_detected() {
        let (_, texts) = sample();
        let mut m: Vec<u8> = texts[1].bytes().collect();
        // Swap two adjacent distinct body characters.
        let pos = (5..m.len() - 1)
            .find(|&i| m[i] != b'-' && m[i + 1] != b'-' && m[i] != m[i + 1])
            .unwrap();
        m.swap(pos, pos + 1);
        assert!(decode_share(core::str::from_utf8(&m).unwrap()).is_err());
    }
}
