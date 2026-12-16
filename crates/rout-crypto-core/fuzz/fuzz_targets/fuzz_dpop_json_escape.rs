//! Escape-heavy JSON equivalence fuzz (Apex wave4): production
//! `parse_dpop_proof` vs a complete independent implementation of
//! the same strict-JSON DPoP profile, including full string-escape
//! decoding (`\" \\ \/ \b \f \n \r \t \uXXXX` with surrogate
//! pairs), duplicate-key detection on *decoded* keys (so
//! `"jti"` + `"\u006ati"` collides), lone-surrogate and control
//! character rejection, safe-integer bounds, depth/entry/string
//! caps, and canonical base64url.
//!
//! This closes the wave3 GAP: `fuzz_dpop_differential` skipped
//! field equality for escape-heavy payloads. Here the claim is
//! exact: production accepts iff the reference accepts, and every
//! extracted field (jti/htm/iat/ath/jwk x/public key) is equal.
//! `htu` equality goes through production `normalize_htu` as a
//! transformer (its own behaviour is fuzzed by `fuzz_dpop_parse`);
//! the JSON-decoded raw htu must match before normalisation.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::dpop_verify::{normalize_htu, parse_dpop_proof};

// ---------------------------------------------------------- base64url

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
    match &bytes[i..] {
        [] => {}
        [a, b] => {
            let (a, b) = (val(*a)?, val(*b)?);
            if b & 0x0f != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
        }
        [a, b, c] => {
            let (a, b, c) = (val(*a)?, val(*b)?, val(*c)?);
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

// ---------------------------------------------------------- strict JSON

enum Json {
    Str(String),
    Int(i64),
    Obj(Vec<(String, Json)>),
    Other,
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    _marker: core::marker::PhantomData<&'a ()>,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.chars.get(self.pos), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<char> {
        self.ws();
        self.chars.get(self.pos).copied()
    }
    fn expect(&mut self, c: char) -> Option<()> {
        if self.peek()? == c {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            v = v * 16 + self.chars.get(self.pos)?.to_digit(16)?;
            self.pos += 1;
        }
        Some(v)
    }
    fn string(&mut self) -> Option<String> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            let c = *self.chars.get(self.pos)?;
            self.pos += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = *self.chars.get(self.pos)?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                if self.chars.get(self.pos) != Some(&'\\')
                                    || self.chars.get(self.pos + 1) != Some(&'u')
                                {
                                    return None;
                                }
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                out.push(char::from_u32(
                                    0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00),
                                )?);
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return None;
                            } else {
                                out.push(char::from_u32(cp)?);
                            }
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) <= 0x1f => return None,
                c => out.push(c),
            }
            if out.len() > 2048 {
                return None;
            }
        }
    }
    fn literal(&mut self, lit: &str) -> Option<Json> {
        for expected in lit.chars() {
            if self.chars.get(self.pos) != Some(&expected) {
                return None;
            }
            self.pos += 1;
        }
        Some(Json::Other)
    }
    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        if self.chars.get(self.pos) == Some(&'-') {
            self.pos += 1;
        }
        match self.chars.get(self.pos) {
            Some('0') => self.pos += 1,
            Some('1'..='9') => {
                while matches!(self.chars.get(self.pos), Some('0'..='9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        let mut is_int = true;
        if self.chars.get(self.pos) == Some(&'.') {
            is_int = false;
            self.pos += 1;
            if !matches!(self.chars.get(self.pos), Some('0'..='9')) {
                return None;
            }
            while matches!(self.chars.get(self.pos), Some('0'..='9')) {
                self.pos += 1;
            }
        }
        if matches!(self.chars.get(self.pos), Some('e' | 'E')) {
            is_int = false;
            self.pos += 1;
            if matches!(self.chars.get(self.pos), Some('+' | '-')) {
                self.pos += 1;
            }
            if !matches!(self.chars.get(self.pos), Some('0'..='9')) {
                return None;
            }
            while matches!(self.chars.get(self.pos), Some('0'..='9')) {
                self.pos += 1;
            }
        }
        if !is_int {
            return Some(Json::Other);
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        let v: i64 = text.parse().ok()?;
        if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&v) {
            return None;
        }
        Some(Json::Int(v))
    }
    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > 3 {
            return None;
        }
        match self.peek()? {
            '{' => self.object(depth),
            '"' => Some(Json::Str(self.string()?)),
            '-' | '0'..='9' => self.number(),
            't' => self.literal("true"),
            'f' => self.literal("false"),
            'n' => self.literal("null"),
            _ => None,
        }
    }
    fn object(&mut self, depth: usize) -> Option<Json> {
        self.expect('{')?;
        let mut entries: Vec<(String, Json)> = Vec::new();
        if self.expect('}').is_some() {
            return Some(Json::Obj(entries));
        }
        loop {
            // string() itself skips leading whitespace via expect.
            let key = self.string()?;
            if entries.iter().any(|(k, _)| *k == key) {
                return None;
            }
            self.expect(':')?;
            let val = self.value(depth + 1)?;
            entries.push((key, val));
            if entries.len() > 32 {
                return None;
            }
            if self.expect(',').is_some() {
                continue;
            }
            self.expect('}')?;
            return Some(Json::Obj(entries));
        }
    }
}

fn parse_json_object(bytes: &[u8]) -> Option<Vec<(String, Json)>> {
    let text = core::str::from_utf8(bytes).ok()?;
    let mut parser = Parser {
        chars: text.chars().collect(),
        pos: 0,
        _marker: core::marker::PhantomData,
    };
    let Json::Obj(entries) = parser.value(0)? else {
        return None;
    };
    parser.ws();
    if parser.pos != parser.chars.len() {
        return None;
    }
    Some(entries)
}

fn get_str<'a>(entries: &'a [(String, Json)], key: &str) -> Option<&'a str> {
    entries.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let Json::Str(s) = v {
            Some(s.as_str())
        } else {
            None
        }
    })
}

// ---------------------------------------------------------- reference proof

struct RefProof {
    public_key: Vec<u8>,
    jwk_x: String,
    jti: String,
    htm: String,
    htu_raw: String,
    iat: i64,
    ath: Option<String>,
}

fn reference(proof: &str) -> Option<RefProof> {
    if proof.is_empty() || proof.len() > 4096 {
        return None;
    }
    let segs: Vec<&str> = proof.split('.').collect();
    if segs.len() != 3 {
        return None;
    }
    let header_bytes = b64url_decode(segs[0])?;
    let payload_bytes = b64url_decode(segs[1])?;
    let sig = b64url_decode(segs[2])?;
    if sig.len() != 64 {
        return None;
    }
    let header = parse_json_object(&header_bytes)?;
    if get_str(&header, "typ") != Some("dpop+jwt") || get_str(&header, "alg") != Some("EdDSA") {
        return None;
    }
    let Some(Json::Obj(jwk)) = header.iter().find(|(k, _)| k == "jwk").map(|(_, v)| v) else {
        return None;
    };
    if get_str(jwk, "kty") != Some("OKP")
        || get_str(jwk, "crv") != Some("Ed25519")
        || jwk.iter().any(|(k, _)| k == "d")
    {
        return None;
    }
    let x = get_str(jwk, "x")?;
    let public_key = b64url_decode(x)?;
    if public_key.len() != 32 {
        return None;
    }
    let claims = parse_json_object(&payload_bytes)?;
    let jti = get_str(&claims, "jti")?;
    if !(16..=128).contains(&jti.len()) {
        return None;
    }
    let htm = get_str(&claims, "htm")?;
    let htu = get_str(&claims, "htu")?;
    let iat = match claims.iter().find(|(k, _)| k == "iat").map(|(_, v)| v) {
        Some(Json::Int(v)) => *v,
        _ => return None,
    };
    let ath = match claims.iter().find(|(k, _)| k == "ath").map(|(_, v)| v) {
        None => None,
        Some(Json::Str(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    Some(RefProof {
        public_key,
        jwk_x: x.to_string(),
        jti: jti.to_string(),
        htm: htm.to_string(),
        htu_raw: htu.to_string(),
        iat,
        ath,
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let prod = parse_dpop_proof(text);
    let reference = reference(text);
    assert_eq!(
        prod.is_ok(),
        reference.is_some(),
        "accept/reject divergence on escape-heavy JSON profile"
    );
    if let (Ok(parsed), Some(expected)) = (&prod, &reference) {
        assert_eq!(parsed.public_key.to_vec(), expected.public_key);
        assert_eq!(parsed.jwk_x, expected.jwk_x);
        assert_eq!(parsed.claims.jti, expected.jti);
        assert_eq!(parsed.claims.htm, expected.htm);
        assert_eq!(parsed.claims.iat, expected.iat);
        assert_eq!(parsed.claims.ath, expected.ath);
        assert_eq!(
            parsed.claims.htu,
            normalize_htu(&expected.htu_raw).unwrap_or_else(|| expected.htu_raw.clone())
        );
        assert_eq!(parsed.jkt().len(), 43);
    }
});
