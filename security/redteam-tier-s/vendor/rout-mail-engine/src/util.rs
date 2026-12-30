//! Shared primitives: SHA-256, HMAC-SHA256, constant-time equality,
//! Crockford base32 and base64. No hand-rolled cryptography: hashing
//! and HMAC are RustCrypto (`sha2`, `hmac`), constant-time compare is
//! `subtle`. The encodings are pure data formats, implemented here so
//! the crate carries no extra dependency for them, and are pinned by
//! round-trip + known-answer tests and a Kani harness (Crockford).

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub type HmacSha256 = Hmac<Sha256>;

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

#[must_use]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HMAC-SHA256 over domain-separated parts. Each part is length
/// prefixed so `("ab","c")` and `("a","bc")` can never collide: every
/// MAC in this crate binds a tuple, and tuple ambiguity is exactly
/// how alias/SRS tokens get transplanted between contexts.
#[must_use]
pub fn hmac_parts(key: &[u8], domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable_hmac_key());
    mac.update(b"rout-mail/v1\0");
    mac.update(domain.as_bytes());
    mac.update(b"\0");
    for p in parts {
        mac.update(&(p.len() as u64).to_be_bytes());
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

// HMAC accepts keys of any length; new_from_slice only errors for
// fixed-size key types, which Hmac is not. This branch is therefore
// unreachable by construction, and is a hard abort rather than a
// fallback MAC if that invariant ever changes upstream.
fn unreachable_hmac_key() -> HmacSha256 {
    std::process::abort()
}

/// Constant-time equality for equal-length inputs; length itself is
/// not secret in any use here (tags and hashes are fixed size).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

// ---------------------------------------------------------------------
// Crockford base32 (no padding, lowercase on the wire for addresses).
// Alphabet excludes i/l/o/u to avoid visual confusion in local-parts.
// ---------------------------------------------------------------------

pub const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Fixed-buffer Crockford encode core (no allocation): writes into
/// `out`, returns bytes written. The String API wraps this; Kani
/// proves this core symbolically.
#[must_use]
pub fn crockford_encode_buf(data: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut written = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            *out.get_mut(written)? = CROCKFORD[idx];
            written += 1;
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        *out.get_mut(written)? = CROCKFORD[idx];
        written += 1;
    }
    Some(written)
}

#[must_use]
pub fn crockford_encode(data: &[u8]) -> String {
    let mut buf = vec![0u8; data.len().div_ceil(5) * 8];
    let n = crockford_encode_buf(data, &mut buf).unwrap_or(0);
    buf.truncate(n);
    // Alphabet is ASCII by construction.
    String::from_utf8(buf).unwrap_or_default()
}

fn crockford_value(c: u8) -> Option<u32> {
    // Alphabet 0123456789abcdefghjkmnpqrstvwxyz as range arithmetic:
    // no table scan, and the gaps are exactly i/l/o/u.
    Some(match c {
        b'0'..=b'9' => u32::from(c - b'0'),
        b'a'..=b'h' => u32::from(c - b'a') + 10,
        b'j'..=b'k' => u32::from(c - b'j') + 18,
        b'm'..=b'n' => u32::from(c - b'm') + 20,
        b'p'..=b't' => u32::from(c - b'p') + 22,
        b'v'..=b'z' => u32::from(c - b'v') + 27,
        _ => return None,
    })
}

/// Strict decode: rejects padding, uppercase, confusables (i/l/o/u),
/// non-canonical trailing bits and lengths that cannot occur.
/// Fixed-buffer Crockford decode core (no allocation), strict:
/// rejects padding, uppercase, confusables (i/l/o/u), non-canonical
/// trailing bits and lengths that cannot occur.
#[must_use]
pub fn crockford_decode_buf(bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    match bytes.len() % 8 {
        0 | 2 | 4 | 5 | 7 => {}
        _ => return None,
    }
    let mut written = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in bytes {
        let v = crockford_value(c)?;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(written)? = ((acc >> bits) & 0xff) as u8;
            written += 1;
        }
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(written)
}

#[must_use]
pub fn crockford_decode(s: &str) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; s.len() * 5 / 8 + 1];
    let n = crockford_decode_buf(s.as_bytes(), &mut buf)?;
    buf.truncate(n);
    Some(buf)
}

// ---------------------------------------------------------------------
// Base64 (RFC 4648, standard alphabet, with padding) for DKIM/ARC.
// ---------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[must_use]
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[must_use]
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u32> { B64.iter().position(|&x| x == c).map(|p| p as u32) };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for (i, chunk) in clean.chunks(4).enumerate() {
        let last = (i + 1) * 4 == clean.len();
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 0 && (!last || pad > 2 || chunk[4 - pad..].iter().any(|&c| c != b'=')) {
            return None;
        }
        let mut n: u32 = 0;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { val(c)? };
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Lowercase hex, for hashes in headers/logs.
#[must_use]
pub fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    out
}

/// Domain validation shared by firewall/alias/SRS: LDH labels, at
/// least two labels, no leading/trailing hyphen or dot, ASCII only.
/// Input is expected already lowercased by the caller where noted.
#[must_use]
pub fn valid_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 || !d.is_ascii() || d != d.to_ascii_lowercase() {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    }) && labels
        .last()
        .is_some_and(|t| t.len() >= 2 && t.bytes().all(|c| c.is_ascii_alphabetic()))
}

/// Normalise an address for comparison: trim, lowercase the domain,
/// keep the local-part case (RFC 5321: local-part is case-sensitive;
/// ROUT policy lowercases it too, but only inside this engine's own
/// alias namespace, which is generated lowercase).
#[must_use]
pub fn split_address(addr: &str) -> Option<(String, String)> {
    let addr = addr.trim().trim_start_matches('<').trim_end_matches('>');
    let (local, domain) = addr.rsplit_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || local.bytes().any(|c| c <= b' ' || c >= 0x7f || c == b'@')
    {
        return None;
    }
    let domain = domain.to_ascii_lowercase();
    if !valid_domain(&domain) {
        return None;
    }
    Some((local.to_string(), domain))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn crockford_known_answer_and_roundtrip() {
        assert_eq!(crockford_encode(b""), "");
        assert_eq!(crockford_encode(&[0xff]), "zw");
        assert_eq!(crockford_encode(b"hello"), "d1jprv3f");
        for len in 0..40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            let enc = crockford_encode(&data);
            assert_eq!(crockford_decode(&enc).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn crockford_rejects_noncanonical() {
        assert_eq!(crockford_decode("zw"), Some(vec![0xff]));
        assert_eq!(crockford_decode("zx"), None); // trailing bits set
        assert_eq!(crockford_decode("ZW"), None); // uppercase
        assert_eq!(crockford_decode("ilou"), None); // confusables
        assert_eq!(crockford_decode("z"), None); // impossible length
        assert_eq!(crockford_decode("zw=="), None); // padding
    }

    #[test]
    fn b64_roundtrip_and_rejects() {
        for (raw, enc) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(raw), enc);
            assert_eq!(b64_decode(enc).unwrap(), raw);
        }
        assert_eq!(b64_decode("Zg="), None);
        assert_eq!(b64_decode("Z==g"), None);
        assert_eq!(b64_decode("Zm9v YmFy").unwrap(), b"foobar");
    }

    #[test]
    fn hmac_tuple_ambiguity_is_separated() {
        let k = [7u8; 32];
        assert_ne!(
            hmac_parts(&k, "x", &[b"ab", b"c"]),
            hmac_parts(&k, "x", &[b"a", b"bc"])
        );
        assert_ne!(hmac_parts(&k, "x", &[b"a"]), hmac_parts(&k, "y", &[b"a"]));
    }

    #[test]
    fn domain_and_address_validation() {
        assert!(valid_domain("rout.be"));
        assert!(valid_domain("mail.routmail.eu"));
        assert!(!valid_domain("rout"));
        assert!(!valid_domain("-rout.be"));
        assert!(!valid_domain("rout.b"));
        assert!(!valid_domain("Rout.be"));
        assert_eq!(
            split_address("<Alias@Rout.BE>"),
            Some(("Alias".into(), "rout.be".into()))
        );
        assert_eq!(split_address("a b@rout.be"), None);
        assert_eq!(split_address("a@b@rout.be"), None);
    }
}
