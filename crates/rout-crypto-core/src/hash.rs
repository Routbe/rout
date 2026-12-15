//! Hash/KDF primitives consolidated from the TS crypto paths.
//!
//! SHA-256/384/512 come from RustCrypto `sha2` (exact-pinned, `no_std`);
//! this module owns the constructions ROUT builds on them — HMAC-SHA-256
//! (RFC 2104), HKDF-SHA-256 extract/expand (RFC 5869) and the strict
//! base64url/base64/hex codecs the wire formats use — so the TS copies
//! (`@noble/hashes` calls scattered over `src/lib`) have one audited
//! Rust counterpart with RFC test vectors. No compression function is
//! hand-rolled here.
//!
//! Secret inputs are borrowed; derived keys are returned in
//! [`SecretBytes`] (zeroize-on-drop) wherever the output is key
//! material. Intermediate PRKs are zeroized before return.

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroize;

use crate::secret::SecretBytes;

/// SHA-256 digest (FIPS 180-4).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-384 digest (FIPS 180-4).
pub fn sha384(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

/// SHA-512 digest (FIPS 180-4).
pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// SHA-256 over concatenated parts without materialising the join
/// (labels || context || payload shapes used across ROUT).
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// HMAC-SHA-256 (RFC 2104). Keys longer than the 64-byte block are
/// hashed first, per spec; the padded key block is zeroized.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = block[i] ^ 0x36;
        opad[i] = block[i] ^ 0x5c;
    }
    block.zeroize();
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    ipad.zeroize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    opad.zeroize();
    outer.finalize().into()
}

/// HKDF-SHA-256 extract (RFC 5869 §2.2): PRK = HMAC(salt, IKM); an
/// absent/empty salt is HashLen zeros, exactly as `@noble/hashes`
/// treats the string salts ROUT passes.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> SecretBytes {
    let zero_salt = [0u8; 32];
    let effective = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    SecretBytes::new(hmac_sha256(effective, ikm).to_vec())
}

/// HKDF-SHA-256 expand (RFC 5869 §2.3). `len` must be 1..=255*32;
/// anything else is refused rather than truncated.
pub fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Option<SecretBytes> {
    if prk.len() < 32 || len == 0 || len > 255 * 32 {
        return None;
    }
    let mut okm = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < len {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(counter);
        t.zeroize();
        t = hmac_sha256(prk, &msg).to_vec();
        msg.zeroize();
        let take = core::cmp::min(32, len - okm.len());
        okm.extend_from_slice(&t[..take]);
        counter = counter.wrapping_add(1);
    }
    t.zeroize();
    Some(SecretBytes::new(okm))
}

/// Full HKDF-SHA-256 (extract + expand), the shape every ROUT call
/// site uses. The PRK never escapes and is zeroized on drop.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Option<SecretBytes> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(prk.expose(), info, len)
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_with(alphabet: &[u8; 64], data: &[u8], padding: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(n >> 6) as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[n as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
    }
    out
}

/// Base64url without padding (RFC 4648 §5) — the ROUT wire form.
pub fn base64url_encode(data: &[u8]) -> String {
    encode_with(B64URL, data, false)
}

/// Standard base64 with padding — only for the stored token-hash form
/// (`src/lib/auth/token-hash.server.ts` keeps `btoa` output verbatim).
pub fn base64_encode(data: &[u8]) -> String {
    encode_with(B64STD, data, true)
}

fn b64url_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strict base64url decode: no padding, no whitespace, no standard
/// alphabet, and the unused trailing bits of a short final group must
/// be zero (canonical form). The TS decoders (`atob` after alphabet
/// swap) accept non-canonical trailing bits; refusing them here is
/// fail-closed and cannot reject anything ROUT itself minted, because
/// every ROUT encoder emits canonical form. Length % 4 == 1 is
/// impossible in canonical base64 and is refused.
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 3);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, &c) in chunk.iter().enumerate() {
            vals[i] = b64url_value(c)?;
        }
        match chunk.len() {
            4 => {
                out.push((vals[0] << 2) | (vals[1] >> 4));
                out.push((vals[1] << 4) | (vals[2] >> 2));
                out.push((vals[2] << 6) | vals[3]);
            }
            3 => {
                // 18 bits carry 16; the low 2 bits must be zero.
                if vals[2] & 0b11 != 0 {
                    return None;
                }
                out.push((vals[0] << 2) | (vals[1] >> 4));
                out.push((vals[1] << 4) | (vals[2] >> 2));
            }
            2 => {
                // 12 bits carry 8; the low 4 bits must be zero.
                if vals[1] & 0b1111 != 0 {
                    return None;
                }
                out.push((vals[0] << 2) | (vals[1] >> 4));
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Lowercase hex (scope ids, fingerprints).
pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn sha256_fips_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex_encode(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(sha256_parts(&[b"a", b"b", b"c"]), sha256(b"abc"));
    }

    #[test]
    fn hmac_rfc4231_vectors() {
        // Case 1
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Case 2
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Case 6: key longer than block size.
        assert_eq!(
            hex_encode(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn hkdf_rfc5869_vectors() {
        // Test Case 1 (SHA-256)
        let ikm = [0x0bu8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
        assert_eq!(
            hex_encode(okm.expose()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        // Test Case 3: zero-length salt and info.
        let okm = hkdf_sha256(&ikm, &[], &[], 42).unwrap();
        assert_eq!(
            hex_encode(okm.expose()),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
        assert!(hkdf_sha256(&ikm, &salt, &info, 0).is_none());
        assert!(hkdf_sha256(&ikm, &salt, &info, 255 * 32 + 1).is_none());
        assert!(hkdf_expand(&[0u8; 31], &info, 32).is_none());
    }

    #[test]
    fn base64url_strict_canonical() {
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64_encode(&[0xfb, 0xff]), "+/8=");
        assert_eq!(base64url_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(base64url_decode("Zg").unwrap(), b"f");
        // Non-canonical trailing bits, padding, std alphabet, bad length.
        assert!(base64url_decode("Zh").is_none());
        assert!(base64url_decode("Zm9").is_none());
        assert!(base64url_decode("Zg==").is_none());
        assert!(base64url_decode("+/8").is_none());
        assert!(base64url_decode("Z").is_none());
        assert!(base64url_decode("Zm9v\n").is_none());
        let data: Vec<u8> = (0u8..=255).collect();
        assert_eq!(base64url_decode(&base64url_encode(&data)).unwrap(), data);
        let _ = vec![0u8];
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn base64url_roundtrip_bounded() {
        // Concrete boundary vectors (symbolic alloc-heavy round-trip
        // does not model-check in bounded time; fuzz_token_opaque
        // covers arbitrary inputs).
        for data in [[0u8; 3], [255u8; 3], [1u8, 2, 3]] {
            let encoded = base64url_encode(&data);
            let decoded = base64url_decode(&encoded).expect("own encoding decodes");
            assert_eq!(decoded.as_slice(), &data[..]);
        }
        assert!(base64url_decode("Zh").is_none());
        assert!(base64url_decode("Zg==").is_none());
    }

    #[kani::proof]
    fn hkdf_expand_refuses_out_of_range_lengths() {
        // Concrete boundary lengths: a symbolic length makes Kani
        // unroll the expand loop symbolically.
        for len in [0usize, 255 * 32 + 1] {
            assert!(hkdf_expand(&[0u8; 32], b"info", len).is_none());
        }
        assert!(hkdf_expand(&[0u8; 31], b"info", 32).is_none());
    }
}
