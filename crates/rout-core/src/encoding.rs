//! Small canonical encodings shared by the core: `lp(x)` length
//! prefixing, lowercase hex, and strict canonical base64
//! (standard alphabet, padding required, re-encoding must
//! reproduce the input exactly — KR2-S1 encoding rules).

use alloc::{string::String, vec::Vec};

/// Append `lp(x) = u32be(len(x)) || x`. Panics only if `x` exceeds
/// u32::MAX, which no caller-sized field can; lengths are capped by
/// callers before this point.
pub fn push_lp(out: &mut Vec<u8>, x: &[u8]) {
    let len = u32::try_from(x.len()).expect("lp field exceeds u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(x);
}

pub fn lp(x: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + x.len());
    push_lp(&mut out, x);
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[(((b[1] & 0xf) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Strict canonical decode: length multiple of 4, alphabet and
/// padding exact, and re-encoding the result must reproduce the
/// input byte-for-byte (rejects non-zero trailing bits).
pub fn base64_decode_canonical(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for (i, &c) in bytes.iter().enumerate() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                // Padding only in the final two positions.
                if i < bytes.len() - 2 {
                    return None;
                }
                0
            }
            _ => return None,
        };
        vals.push(v);
    }
    let pad = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for quad in vals.chunks(4) {
        out.push((quad[0] << 2) | (quad[1] >> 4));
        out.push(((quad[1] & 0xf) << 4) | (quad[2] >> 2));
        out.push(((quad[2] & 3) << 6) | quad[3]);
    }
    out.truncate(out.len() - pad);
    if base64_encode(&out) != s {
        return None;
    }
    Some(out)
}

pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_canonical_roundtrip_and_rejects() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            if data.is_empty() {
                continue;
            }
            let enc = base64_encode(data);
            assert_eq!(base64_decode_canonical(&enc).unwrap(), data);
        }
        // Non-canonical trailing bits, missing padding, bad alphabet.
        assert!(base64_decode_canonical("Zh==").is_none());
        assert!(base64_decode_canonical("Zm8").is_none());
        assert!(base64_decode_canonical("Zm$=").is_none());
        assert!(base64_decode_canonical("").is_none());
        assert!(base64_decode_canonical("====").is_none());
    }
}
