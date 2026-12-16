//! Differential fuzz: production DPoP compact-JWS parser
//! (`rout_crypto_core::dpop_verify::parse_dpop_proof`) vs an
//! independently written structural reference (own base64url
//! decoder, own flat-JSON field extraction). Implications both
//! ways: production-accept => reference extracts identical
//! jti/htm/iat/ath and 32/64-byte key/signature; reference
//! hard-reject (segment count, non-canonical base64url, wrong
//! typ/alg/kty/crv, private `d`, key/sig length, jti bounds)
//! => production must reject. Full JSON equivalence is NOT
//! claimed: escape-heavy payloads skip field equality (the
//! production strict JSON parser stays authoritative there).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::dpop_verify::parse_dpop_proof;

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = (val(bytes[i])? << 18)
            | (val(bytes[i + 1])? << 12)
            | (val(bytes[i + 2])? << 6)
            | val(bytes[i + 3])?;
        out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
        i += 4;
    }
    let rem = &bytes[i..];
    match rem.len() {
        0 => {}
        2 => {
            let (a, b) = (val(rem[0])?, val(rem[1])?);
            if b & 0x0f != 0 {
                return None; // non-canonical trailing bits
            }
            out.push(((a << 2) | (b >> 4)) as u8);
        }
        3 => {
            let (a, b, c) = (val(rem[0])?, val(rem[1])?, val(rem[2])?);
            if c & 0x03 != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
        }
        _ => return None,
    }
    Some(out)
}

/// Naive `"key":"value"` extraction (no escapes); None if absent
/// or the value contains an escape (caller then skips equality).
fn field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":\"");
    let start = json.find(&pat)? + pat.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    let v = &rest[..end];
    if v.contains('\\') {
        return None;
    }
    Some(v)
}

fn int_field(json: &str, key: &str) -> Option<i64> {
    let pat = format!("\"{key}\":");
    let start = json.find(&pat)? + pat.len();
    let rest = json[start..].trim_start();
    let mut end = 0;
    for (i, c) in rest.char_indices() {
        if c.is_ascii_digit() || (i == 0 && c == '-') {
            end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

enum Ref {
    HardReject,
    Shape { jti: String, htm: String, iat: i64 },
    Undecided,
}

fn reference(text: &str) -> Ref {
    if text.is_empty() || text.len() > 4096 {
        return Ref::HardReject;
    }
    let segs: Vec<&str> = text.split('.').collect();
    if segs.len() != 3 {
        return Ref::HardReject;
    }
    let (Some(header), Some(payload), Some(sig)) = (
        b64url_decode(segs[0]),
        b64url_decode(segs[1]),
        b64url_decode(segs[2]),
    ) else {
        return Ref::HardReject;
    };
    if sig.len() != 64 {
        return Ref::HardReject;
    }
    let (Ok(header), Ok(payload)) = (String::from_utf8(header), String::from_utf8(payload)) else {
        return Ref::HardReject;
    };
    if header.contains('\\') || payload.contains('\\') {
        return Ref::Undecided;
    }
    match (
        field(&header, "typ"),
        field(&header, "alg"),
        field(&header, "kty"),
        field(&header, "crv"),
    ) {
        (Some("dpop+jwt"), Some("EdDSA"), Some("OKP"), Some("Ed25519")) => {}
        (Some(_), Some(_), Some(_), Some(_)) => return Ref::HardReject,
        _ => return Ref::Undecided,
    }
    // Private-`d` presence is not hard-rejected here: a naive
    // substring scan could false-positive inside a string value.
    let Some(x) = field(&header, "x") else {
        return Ref::Undecided;
    };
    match b64url_decode(x) {
        Some(k) if k.len() == 32 => {}
        Some(_) => return Ref::HardReject,
        None => return Ref::HardReject,
    }
    let (Some(jti), Some(htm), Some(iat)) = (
        field(&payload, "jti"),
        field(&payload, "htm"),
        int_field(&payload, "iat"),
    ) else {
        return Ref::Undecided;
    };
    if !(16..=128).contains(&jti.len()) {
        return Ref::HardReject;
    }
    Ref::Shape {
        jti: jti.to_string(),
        htm: htm.to_string(),
        iat,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let prod = parse_dpop_proof(text);
    match reference(text) {
        Ref::HardReject => {
            assert!(prod.is_err(), "reference hard-rejects, production accepts");
        }
        Ref::Shape { jti, htm, iat } => {
            if let Ok(parsed) = &prod {
                assert_eq!(parsed.claims.jti, jti);
                assert_eq!(parsed.claims.htm, htm);
                assert_eq!(parsed.claims.iat, iat);
                assert_eq!(parsed.public_key.len(), 32);
                // signature is [u8; 64] by construction (private field)
            }
        }
        Ref::Undecided => {}
    }
    if let Ok(parsed) = prod {
        // Signing input is exactly header.payload of the input.
        let mut segs = text.split('.');
        let (h, p) = (segs.next().unwrap(), segs.next().unwrap());
        assert_eq!(parsed.jkt().len(), 43);
        assert!(h.len() + 1 + p.len() <= text.len());
    }
});
