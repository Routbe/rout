//! ROUT / Delplanche — ROUTMF03 manifest verification in pure safe Rust.
//!
//! Mirrors `tuf/routmf03.py` semantics exactly (same magic, same
//! anti-freeze rule, same canonical payload, same threshold logic) so the
//! edge binary does not need a Python interpreter in its trust path:
//! a manifest is rejected when `now - issued_at > max_age_seconds`, even
//! if `expires_at` is far in the future and every signature is valid.
//! `max_age_seconds` is capped by local policy (7 days).
//!
//! Ed25519 verification is RFC 8032 cofactorless verification
//! (`[S]B == R + [H]A`, `S < L`), implemented here with no dependencies
//! and no unsafe code. It is verify-only: no signing key ever lives in
//! this crate. Cross-checked against the RFC 8032 test vector and the
//! Python test signer in `tuf/` (see tests at the bottom + e2e script).

use std::collections::BTreeMap;

pub const MAGIC: &str = "ROUTMF03";
pub const MAX_AGE_POLICY_CAP: i64 = 7 * 24 * 3600;
pub const CLOCK_SKEW: i64 = 300;
pub const MANIFEST_MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub version: u64,
    pub issued_at: i64,
    pub max_age_seconds: i64,
    pub expires_at: i64,
    pub targets: BTreeMap<String, Target>,
    /// Number of distinct trusted signatures that verified.
    pub valid_signatures: usize,
}

pub fn key_id(pubkey: &[u8; 32]) -> String {
    crate::sha256_hex(pubkey)[..16].to_string()
}

/// Parse + fully verify a ROUTMF03 manifest.
/// `trust_root`: (key_id, pubkey) pairs pinned by the operator.
/// `threshold`: minimum distinct valid trusted signatures (>= 1).
/// `now`: unix seconds. `last_seen_version`: rollback floor (0 = none).
/// Structural + freshness verification only (magic, anti-freeze,
/// rollback, target schema, signature-entry shape). Signature trust
/// is NOT established here; callers must either use
/// `parse_and_verify` or pin the exact manifest bytes out-of-band.
pub fn parse_structure(
    bytes: &[u8],
    now: i64,
    last_seen_version: u64,
) -> Result<(Manifest, Vec<(String, String)>), String> {
    if bytes.len() > MANIFEST_MAX_BYTES {
        return Err(format!(
            "manifest {} bytes exceeds cap {MANIFEST_MAX_BYTES}",
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "manifest is not UTF-8".to_string())?;
    let value = json::parse(text)?;
    let obj = match &value {
        json::Value::Obj(m) => m,
        _ => return Err("manifest is not an object".into()),
    };
    const TOP_KEYS: [&str; 7] = [
        "magic",
        "version",
        "issued_at",
        "max_age_seconds",
        "expires_at",
        "targets",
        "signatures",
    ];
    for (k, _) in obj {
        if !TOP_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown top-level key: {k}"));
        }
    }
    let get = |k: &str| -> Result<&json::Value, String> {
        obj.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v)
            .ok_or_else(|| format!("missing key: {k}"))
    };
    if get("magic")? != &json::Value::Str(MAGIC.into()) {
        return Err("magic != ROUTMF03".into());
    }
    let int = |k: &str| -> Result<i64, String> {
        match get(k)? {
            json::Value::Int(i) => Ok(*i),
            _ => Err(format!("{k} must be an integer")),
        }
    };
    let version_i = int("version")?;
    let issued = int("issued_at")?;
    let max_age = int("max_age_seconds")?;
    let expires = int("expires_at")?;
    if version_i < 1 {
        return Err("version < 1".into());
    }
    let version = version_i as u64;
    if version <= last_seen_version {
        return Err(format!(
            "rollback: version {version} <= last seen {last_seen_version}"
        ));
    }
    if max_age <= 0 {
        return Err("max_age_seconds <= 0".into());
    }
    if max_age > MAX_AGE_POLICY_CAP {
        return Err(format!(
            "max_age_seconds {max_age} exceeds policy cap {MAX_AGE_POLICY_CAP}"
        ));
    }
    if issued > now + CLOCK_SKEW {
        return Err("issued_at in the future beyond clock skew".into());
    }
    // ANTI-FREEZE: freshness bound to issuance, independent of expires_at.
    if now - issued > max_age {
        return Err(format!(
            "anti-freeze: manifest age {}s exceeds max_age {max_age}s",
            now - issued
        ));
    }
    if now >= expires {
        return Err("manifest expired".into());
    }
    if expires - issued > max_age {
        return Err("expires_at beyond issued_at + max_age (inconsistent)".into());
    }
    let targets_obj = match get("targets")? {
        json::Value::Obj(m) if !m.is_empty() => m,
        _ => return Err("targets must be a non-empty object".into()),
    };
    let mut targets = BTreeMap::new();
    for (path, meta) in targets_obj {
        if path.starts_with('/') || path.split('/').any(|s| s == "..") || path.contains('\\') {
            return Err(format!("unsafe target path: {path:?}"));
        }
        let meta_obj = match meta {
            json::Value::Obj(m) => m,
            _ => return Err(format!("target {path}: meta must be an object")),
        };
        if meta_obj.len() != 2
            || !meta_obj.iter().any(|(k, _)| k == "sha256")
            || !meta_obj.iter().any(|(k, _)| k == "size")
        {
            return Err(format!("target {path}: meta must be exactly sha256+size"));
        }
        let sha = match meta_obj.iter().find(|(k, _)| k == "sha256").map(|(_, v)| v) {
            Some(json::Value::Str(s))
                if s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                s.clone()
            }
            _ => return Err(format!("target {path}: sha256 not 64 lowercase hex")),
        };
        let size = match meta_obj.iter().find(|(k, _)| k == "size").map(|(_, v)| v) {
            Some(json::Value::Int(i)) if *i >= 0 => *i as u64,
            _ => {
                return Err(format!(
                    "target {path}: size must be a non-negative integer"
                ))
            }
        };
        targets.insert(path.clone(), Target { sha256: sha, size });
    }
    let sigs = match get("signatures")? {
        json::Value::Arr(a) if !a.is_empty() => a,
        _ => return Err("signatures must be a non-empty list".into()),
    };
    let mut sig_entries: Vec<(String, String)> = Vec::new();
    for entry in sigs {
        let entry_obj = match entry {
            json::Value::Obj(m) => m,
            _ => return Err("signature entry must be an object".into()),
        };
        if entry_obj.len() != 2
            || !entry_obj.iter().any(|(k, _)| k == "key_id")
            || !entry_obj.iter().any(|(k, _)| k == "sig")
        {
            return Err("signature entry must be exactly key_id+sig".into());
        }
        let kid = match entry_obj
            .iter()
            .find(|(k, _)| k == "key_id")
            .map(|(_, v)| v)
        {
            Some(json::Value::Str(s)) => s.clone(),
            _ => return Err("key_id must be a string".into()),
        };
        let sig_hex = match entry_obj.iter().find(|(k, _)| k == "sig").map(|(_, v)| v) {
            Some(json::Value::Str(s)) => s.clone(),
            _ => return Err("sig must be a string".into()),
        };
        let sig = hex_decode(&sig_hex).ok_or("signature not hex")?;
        if sig.len() != 64 {
            return Err("signature must be 64 bytes".into());
        }
        sig_entries.push((kid, sig_hex));
    }
    Ok((
        Manifest {
            version,
            issued_at: issued,
            max_age_seconds: max_age,
            expires_at: expires,
            targets,
            valid_signatures: 0,
        },
        sig_entries,
    ))
}

pub fn parse_and_verify(
    bytes: &[u8],
    trust_root: &[(String, [u8; 32])],
    threshold: usize,
    now: i64,
    last_seen_version: u64,
) -> Result<Manifest, String> {
    if threshold < 1 {
        return Err("threshold < 1".into());
    }
    let (mut manifest, sig_entries) = parse_structure(bytes, now, last_seen_version)?;
    // Canonical payload needs the parsed value; re-parse is cheap
    // (<=256KiB) and keeps one structural code path.
    let text = std::str::from_utf8(bytes).map_err(|_| "manifest is not UTF-8".to_string())?;
    let value = json::parse(text)?;
    let payload = canonical_payload(&value);
    let mut valid: Vec<String> = Vec::new();
    for (kid, sig_hex) in &sig_entries {
        let Some((_, pubkey)) = trust_root.iter().find(|(k, _)| k == kid) else {
            continue; // untrusted key: ignored, never counts
        };
        if key_id(pubkey) != *kid {
            return Err(format!("key_id {kid} does not match trust-root key"));
        }
        let sig = hex_decode(sig_hex).ok_or("signature not hex")?;
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig);
        if ed25519_verify(pubkey, &payload, &sig_arr) && !valid.contains(kid) {
            valid.push(kid.clone());
        }
    }
    if valid.len() < threshold {
        return Err(format!(
            "threshold not met: {} valid < {threshold}",
            valid.len()
        ));
    }
    manifest.valid_signatures = valid.len();
    Ok(manifest)
}

/// Canonical signed payload: `ROUTMF03\n` + JSON of the manifest without
/// `signatures`, keys sorted, `,`/`:` separators, ASCII-escaped strings.
/// Byte-identical to `routmf03.canonical_payload` in tuf/.
fn canonical_payload(value: &json::Value) -> Vec<u8> {
    let mut out = b"ROUTMF03\n".to_vec();
    if let json::Value::Obj(m) = value {
        let body: Vec<(String, json::Value)> = m
            .iter()
            .filter(|(k, _)| k != "signatures")
            .cloned()
            .collect();
        json::write_canonical(&json::Value::Obj(body), &mut out);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nib = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Strict JSON (integers only, no duplicate keys, bounded depth)
// ---------------------------------------------------------------------------

mod json {
    #[derive(Debug, Clone, PartialEq)]
    pub enum Value {
        Null,
        Bool(bool),
        Int(i64),
        Str(String),
        Arr(Vec<Value>),
        Obj(Vec<(String, Value)>),
    }

    pub fn parse(text: &str) -> Result<Value, String> {
        let mut p = Parser {
            b: text.as_bytes(),
            pos: 0,
        };
        p.ws();
        let v = p.value(0)?;
        p.ws();
        if p.pos != p.b.len() {
            return Err("trailing data after JSON value".into());
        }
        Ok(v)
    }

    struct Parser<'a> {
        b: &'a [u8],
        pos: usize,
    }

    impl Parser<'_> {
        fn ws(&mut self) {
            while self.pos < self.b.len()
                && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r')
            {
                self.pos += 1;
            }
        }
        fn peek(&self) -> Result<u8, String> {
            self.b
                .get(self.pos)
                .copied()
                .ok_or("unexpected end of JSON".into())
        }
        fn expect(&mut self, c: u8) -> Result<(), String> {
            if self.peek()? == c {
                self.pos += 1;
                Ok(())
            } else {
                Err(format!("expected {:?} in JSON", c as char))
            }
        }
        fn value(&mut self, depth: usize) -> Result<Value, String> {
            if depth > 16 {
                return Err("JSON nesting too deep".into());
            }
            match self.peek()? {
                b'{' => {
                    self.pos += 1;
                    let mut obj: Vec<(String, Value)> = Vec::new();
                    self.ws();
                    if self.peek()? == b'}' {
                        self.pos += 1;
                        return Ok(Value::Obj(obj));
                    }
                    loop {
                        self.ws();
                        let key = match self.value(depth + 1)? {
                            Value::Str(s) => s,
                            _ => return Err("object key must be a string".into()),
                        };
                        if obj.iter().any(|(k, _)| *k == key) {
                            return Err(format!("duplicate JSON key: {key}"));
                        }
                        self.ws();
                        self.expect(b':')?;
                        self.ws();
                        let val = self.value(depth + 1)?;
                        obj.push((key, val));
                        self.ws();
                        match self.peek()? {
                            b',' => self.pos += 1,
                            b'}' => {
                                self.pos += 1;
                                return Ok(Value::Obj(obj));
                            }
                            _ => return Err("expected , or } in object".into()),
                        }
                    }
                }
                b'[' => {
                    self.pos += 1;
                    let mut arr = Vec::new();
                    self.ws();
                    if self.peek()? == b']' {
                        self.pos += 1;
                        return Ok(Value::Arr(arr));
                    }
                    loop {
                        self.ws();
                        arr.push(self.value(depth + 1)?);
                        self.ws();
                        match self.peek()? {
                            b',' => self.pos += 1,
                            b']' => {
                                self.pos += 1;
                                return Ok(Value::Arr(arr));
                            }
                            _ => return Err("expected , or ] in array".into()),
                        }
                    }
                }
                b'"' => Ok(Value::Str(self.string()?)),
                b't' => self.lit("true", Value::Bool(true)),
                b'f' => self.lit("false", Value::Bool(false)),
                b'n' => self.lit("null", Value::Null),
                b'-' | b'0'..=b'9' => self.number(),
                c => Err(format!("unexpected JSON byte {:?}", c as char)),
            }
        }
        fn lit(&mut self, s: &str, v: Value) -> Result<Value, String> {
            if self.b[self.pos..].starts_with(s.as_bytes()) {
                self.pos += s.len();
                Ok(v)
            } else {
                Err("invalid JSON literal".into())
            }
        }
        fn number(&mut self) -> Result<Value, String> {
            let start = self.pos;
            if self.peek()? == b'-' {
                self.pos += 1;
            }
            match self.peek()? {
                b'0' => self.pos += 1,
                b'1'..=b'9' => {
                    while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                _ => return Err("invalid JSON number".into()),
            }
            // Manifest numbers are integers; floats/exponents are rejected
            // rather than rounded (canonical form must be unambiguous).
            if self.pos < self.b.len() && matches!(self.b[self.pos], b'.' | b'e' | b'E') {
                return Err("non-integer JSON number rejected".into());
            }
            let s = std::str::from_utf8(&self.b[start..self.pos]).unwrap();
            s.parse::<i64>()
                .map(Value::Int)
                .map_err(|_| "JSON integer out of range".into())
        }
        fn hex4(&mut self) -> Result<u32, String> {
            let mut v: u32 = 0;
            for _ in 0..4 {
                let c = self.peek()?;
                self.pos += 1;
                v = (v << 4)
                    | match c {
                        b'0'..=b'9' => (c - b'0') as u32,
                        b'a'..=b'f' => (c - b'a' + 10) as u32,
                        b'A'..=b'F' => (c - b'A' + 10) as u32,
                        _ => return Err("bad \\u escape".into()),
                    };
            }
            Ok(v)
        }
        fn string(&mut self) -> Result<String, String> {
            self.expect(b'"')?;
            let mut out = String::new();
            loop {
                let c = self.peek()?;
                self.pos += 1;
                match c {
                    b'"' => return Ok(out),
                    b'\\' => match self.peek()? {
                        b'"' => {
                            self.pos += 1;
                            out.push('"');
                        }
                        b'\\' => {
                            self.pos += 1;
                            out.push('\\');
                        }
                        b'/' => {
                            self.pos += 1;
                            out.push('/');
                        }
                        b'b' => {
                            self.pos += 1;
                            out.push('\u{8}');
                        }
                        b'f' => {
                            self.pos += 1;
                            out.push('\u{c}');
                        }
                        b'n' => {
                            self.pos += 1;
                            out.push('\n');
                        }
                        b'r' => {
                            self.pos += 1;
                            out.push('\r');
                        }
                        b't' => {
                            self.pos += 1;
                            out.push('\t');
                        }
                        b'u' => {
                            self.pos += 1;
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // High surrogate: require \uDC00-\uDFFF next.
                                if self.b[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err("bad surrogate pair".into());
                                    }
                                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(char::from_u32(cp).ok_or("bad codepoint")?);
                                } else {
                                    return Err("lone high surrogate".into());
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("lone low surrogate".into());
                            } else {
                                out.push(char::from_u32(hi).ok_or("bad codepoint")?);
                            }
                        }
                        _ => return Err("bad JSON escape".into()),
                    },
                    0x00..=0x1F => return Err("control character in JSON string".into()),
                    _ => {
                        // Copy the full UTF-8 sequence (input is &str, valid).
                        let start = self.pos - 1;
                        let len = if c < 0x80 {
                            1
                        } else if c >= 0xF0 {
                            4
                        } else if c >= 0xE0 {
                            3
                        } else {
                            2
                        };
                        let end = start + len;
                        if end > self.b.len() {
                            return Err("truncated UTF-8 in JSON string".into());
                        }
                        out.push_str(
                            std::str::from_utf8(&self.b[start..end])
                                .map_err(|_| "invalid UTF-8 in JSON string")?,
                        );
                        self.pos = end;
                    }
                }
            }
        }
    }

    /// Python `json.dumps(..., sort_keys=True, separators=(",",":"),
    /// ensure_ascii=True)` byte-equivalent for our value domain.
    pub fn write_canonical(v: &Value, out: &mut Vec<u8>) {
        match v {
            Value::Null => out.extend_from_slice(b"null"),
            Value::Bool(true) => out.extend_from_slice(b"true"),
            Value::Bool(false) => out.extend_from_slice(b"false"),
            Value::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
            Value::Str(s) => write_string(s, out),
            Value::Arr(a) => {
                out.push(b'[');
                for (i, item) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_canonical(item, out);
                }
                out.push(b']');
            }
            Value::Obj(m) => {
                let mut entries: Vec<&(String, Value)> = m.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                out.push(b'{');
                for (i, (k, val)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_string(k, out);
                    out.push(b':');
                    write_canonical(val, out);
                }
                out.push(b'}');
            }
        }
    }

    fn write_string(s: &str, out: &mut Vec<u8>) {
        out.push(b'"');
        for ch in s.chars() {
            match ch {
                '"' => out.extend_from_slice(b"\\\""),
                '\\' => out.extend_from_slice(b"\\\\"),
                '\u{8}' => out.extend_from_slice(b"\\b"),
                '\u{c}' => out.extend_from_slice(b"\\f"),
                '\n' => out.extend_from_slice(b"\\n"),
                '\r' => out.extend_from_slice(b"\\r"),
                '\t' => out.extend_from_slice(b"\\t"),
                c if (c as u32) < 0x20 => {
                    out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
                }
                c if (c as u32) < 0x7F => out.push(c as u8),
                c => {
                    let cp = c as u32;
                    if cp <= 0xFFFF {
                        out.extend_from_slice(format!("\\u{cp:04x}").as_bytes());
                    } else {
                        let v = cp - 0x10000;
                        let hi = 0xD800 + (v >> 10);
                        let lo = 0xDC00 + (v & 0x3FF);
                        out.extend_from_slice(format!("\\u{hi:04x}\\u{lo:04x}").as_bytes());
                    }
                }
            }
        }
        out.push(b'"');
    }
}

// ---------------------------------------------------------------------------
// SHA-512 (FIPS 180-4), needed by Ed25519
// ---------------------------------------------------------------------------

pub fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u128) * 8;
    msg.push(0x80);
    while msg.len() % 128 != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(chunk[8 * i..8 * i + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, hh].iter().enumerate() {
            h[i] = h[i].wrapping_add(*v);
        }
    }
    let mut out = [0u8; 64];
    for (i, v) in h.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&v.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Ed25519 verify (RFC 8032). Field mod q = 2^255 - 19, [u64;4] limbs.
// Not constant-time: verification inputs (pubkey, signature, manifest)
// are all public, so no secret-dependent branching exists here.
// ---------------------------------------------------------------------------

type Fe = [u64; 4];
const Q: Fe = [
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];
/// Group order L = 2^252 + 27742317777372353535851937790883648493.
const L: Fe = [
    0x5812_631A_5CF5_D3ED,
    0x14DE_F9DE_A2F7_9CD6,
    0,
    0x1000_0000_0000_0000,
];

fn fe_cmp(a: &Fe, b: &Fe) -> core::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            core::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    core::cmp::Ordering::Equal
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    // a,b < q so sum < 2^256 - 38; conditional subtract q.
    if fe_cmp(&out, &Q) != core::cmp::Ordering::Less {
        out = fe_sub_raw(&out, &Q);
    }
    out
}

fn fe_sub_raw(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut borrow: i128 = 0;
    for i in 0..4 {
        let v = a[i] as i128 - b[i] as i128 - borrow;
        out[i] = v as u64;
        borrow = if v < 0 { 1 } else { 0 };
    }
    out
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    if fe_cmp(a, b) == core::cmp::Ordering::Less {
        fe_sub_raw(&fe_add_raw(a, &Q), b)
    } else {
        fe_sub_raw(a, b)
    }
}

fn fe_add_raw(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    out
}

fn fe_neg(a: &Fe) -> Fe {
    if *a == [0; 4] {
        *a
    } else {
        fe_sub_raw(&Q, a)
    }
}

/// Reduce a 512-bit value mod q using 2^255 == 19 (mod q).
fn fe_reduce512(n: &[u64; 8]) -> Fe {
    // Split at bit 255: lo = n mod 2^255, hi = n >> 255.
    let mut lo: Fe = [n[0], n[1], n[2], n[3] & 0x7FFF_FFFF_FFFF_FFFF];
    let mut hi: Fe = [
        (n[3] >> 63) | (n[4] << 1),
        (n[4] >> 63) | (n[5] << 1),
        (n[5] >> 63) | (n[6] << 1),
        (n[6] >> 63) | (n[7] << 1),
    ];
    // value = lo + 19*hi  (< 2^255 + 19*2^255 < 2^260); fold once more.
    for _ in 0..2 {
        let mut acc = [0u64; 5];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let v = lo[i] as u128 + 19 * hi[i] as u128 + carry;
            acc[i] = v as u64;
            carry = v >> 64;
        }
        acc[4] = carry as u64;
        lo = [acc[0], acc[1], acc[2], acc[3] & 0x7FFF_FFFF_FFFF_FFFF];
        hi = [(acc[3] >> 63) | (acc[4] << 1), 0, 0, 0];
        if hi == [0; 4] {
            break;
        }
    }
    let mut out = fe_add_raw(&lo, &[19 * hi[0], 0, 0, 0]);
    while fe_cmp(&out, &Q) != core::cmp::Ordering::Less {
        out = fe_sub_raw(&out, &Q);
    }
    out
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let v = a[i] as u128 * b[j] as u128 + prod[i + j] as u128 + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    fe_reduce512(&prod)
}

fn fe_pow(a: &Fe, exp: &Fe) -> Fe {
    let mut result: Fe = [1, 0, 0, 0];
    let mut base = *a;
    for i in 0..256 {
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            result = fe_mul(&result, &base);
        }
        if i != 255 {
            base = fe_mul(&base, &base);
        }
    }
    result
}

fn fe_inv(a: &Fe) -> Fe {
    // q - 2
    let mut e = Q;
    e[0] -= 2;
    fe_pow(a, &e)
}

fn fe_from_u64(v: u64) -> Fe {
    [v, 0, 0, 0]
}

fn fe_d() -> Fe {
    // d = -121665 / 121666 mod q
    fe_neg(&fe_mul(&fe_from_u64(121665), &fe_inv(&fe_from_u64(121666))))
}

fn fe_i() -> Fe {
    // I = 2^((q-1)/4) mod q
    let mut e = Q;
    e[0] -= 1; // q-1, then >> 2
    let exp = [
        (e[0] >> 2) | (e[1] << 62),
        (e[1] >> 2) | (e[2] << 62),
        (e[2] >> 2) | (e[3] << 62),
        e[3] >> 2,
    ];
    fe_pow(&fe_from_u64(2), &exp)
}

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn point_identity() -> Point {
    Point {
        x: [0; 4],
        y: [1, 0, 0, 0],
        z: [1, 0, 0, 0],
        t: [0; 4],
    }
}

/// Extended-coordinate addition for a = -1 twisted Edwards (Hisil et al.).
fn point_add(p: &Point, q: &Point, d: &Fe) -> Point {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&fe_from_u64(2), d), &fe_mul(&p.t, &q.t));
    let dd = fe_mul(&fe_from_u64(2), &fe_mul(&p.z, &q.z));
    let e = fe_sub(&b, &a);
    let f = fe_sub(&dd, &c);
    let g = fe_add(&dd, &c);
    let h = fe_add(&b, &a);
    Point {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        t: fe_mul(&e, &h),
        z: fe_mul(&f, &g),
    }
}

fn point_scalarmult(p: &Point, scalar_le: &[u8], d: &Fe) -> Point {
    let mut result = point_identity();
    let mut base = *p;
    let bits = scalar_le.len() * 8;
    for i in 0..bits {
        if (scalar_le[i / 8] >> (i % 8)) & 1 == 1 {
            result = point_add(&result, &base, d);
        }
        if i + 1 != bits {
            base = point_add(&base, &base, d);
        }
    }
    result
}

fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
    }
    out
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&a[i].to_le_bytes());
    }
    out
}

fn point_decode(b: &[u8; 32], d: &Fe, i_const: &Fe) -> Option<Point> {
    let sign = (b[31] >> 7) & 1;
    let mut y_bytes = *b;
    y_bytes[31] &= 0x7F;
    let y = fe_from_bytes(&y_bytes);
    if fe_cmp(&y, &Q) != core::cmp::Ordering::Less {
        return None; // non-canonical y
    }
    // x^2 = (y^2 - 1) / (d*y^2 + 1)
    let y2 = fe_mul(&y, &y);
    let xx = fe_mul(
        &fe_sub(&y2, &fe_from_u64(1)),
        &fe_inv(&fe_add(&fe_mul(d, &y2), &fe_from_u64(1))),
    );
    // x = xx^((q+3)/8)
    let mut e = Q;
    e[0] += 3; // q+3 (no overflow: q0 = ...FFED)
    let exp = [
        (e[0] >> 3) | (e[1] << 61),
        (e[1] >> 3) | (e[2] << 61),
        (e[2] >> 3) | (e[3] << 61),
        e[3] >> 3,
    ];
    let mut x = fe_pow(&xx, &exp);
    if fe_mul(&x, &x) != xx {
        x = fe_mul(&x, i_const);
        if fe_mul(&x, &x) != xx {
            return None;
        }
    }
    if x == [0; 4] && sign == 1 {
        return None;
    }
    if (x[0] & 1) as u8 != sign {
        x = fe_neg(&x);
    }
    Some(Point {
        x,
        y,
        z: [1, 0, 0, 0],
        t: fe_mul(&x, &y),
    })
}

fn point_encode(p: &Point) -> [u8; 32] {
    let inv_z = fe_inv(&p.z);
    let x = fe_mul(&p.x, &inv_z);
    let y = fe_mul(&p.y, &inv_z);
    let mut out = fe_to_bytes(&y);
    if x[0] & 1 == 1 {
        out[31] |= 0x80;
    }
    out
}

pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let d = fe_d();
    let i_const = fe_i();
    let Some(a_point) = point_decode(pubkey, &d, &i_const) else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let Some(r_point) = point_decode(&r_bytes, &d, &i_const) else {
        return false;
    };
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);
    let s = fe_from_bytes(&s_bytes);
    if fe_cmp(&s, &L) != core::cmp::Ordering::Less {
        return false; // S >= L: malleable, reject (RFC 8032)
    }
    // Base point B, compressed: 0x58 || 0x66 * 31.
    let mut b_bytes = [0x66u8; 32];
    b_bytes[0] = 0x58;
    let Some(base) = point_decode(&b_bytes, &d, &i_const) else {
        return false;
    };
    let mut hash_input = Vec::with_capacity(64 + msg.len());
    hash_input.extend_from_slice(&sig[..32]);
    hash_input.extend_from_slice(pubkey);
    hash_input.extend_from_slice(msg);
    let h = sha512(&hash_input);
    // [S]B == R + [H]A  (H as full 512-bit scalar, as in routmf03.py)
    let lhs = point_scalarmult(&base, &s_bytes, &d);
    let rhs = point_add(&r_point, &point_scalarmult(&a_point, &h, &d), &d);
    point_encode(&lhs) == point_encode(&rhs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        hex_decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn sha512_known_vector() {
        let digest = sha512(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn ed25519_rfc8032_test1() {
        // RFC 8032 section 7.1, TEST 1 (empty message).
        let pk = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig: [u8; 64] = hex_decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert!(ed25519_verify(&pk, b"", &sig));
        // Tampered message and tampered signature must fail.
        assert!(!ed25519_verify(&pk, b"x", &sig));
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(!ed25519_verify(&pk, b"", &bad));
        // S >= L must fail even with a valid R.
        let mut malleable = sig;
        malleable[32..].copy_from_slice(&[0xFF; 32]);
        assert!(!ed25519_verify(&pk, b"", &malleable));
    }

    #[test]
    fn canonical_json_matches_python_shape() {
        // Keys sorted, separators tight, non-ASCII escaped like ensure_ascii.
        let v = json::parse("{\"b\":1,\"a\":\"é\\n\",\"c\":[true,null]}").unwrap();
        let mut out = Vec::new();
        json::write_canonical(&v, &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"a\":\"\\u00e9\\n\",\"b\":1,\"c\":[true,null]}"
        );
    }

    #[test]
    fn json_strictness() {
        assert!(json::parse("{\"a\":1,\"a\":2}").is_err(), "duplicate key");
        assert!(json::parse("{\"a\":1.5}").is_err(), "float");
        assert!(json::parse("{\"a\":1} extra").is_err(), "trailing");
        assert!(json::parse("[1,]").is_err(), "trailing comma");
    }

    fn manifest_json(issued: i64, max_age: i64, expires: i64) -> Vec<u8> {
        // Unsigned fixture: signature checks happen after freshness, so
        // freshness rejections are observable without a valid signature.
        format!(
            "{{\"magic\":\"ROUTMF03\",\"version\":1,\"issued_at\":{issued},\
             \"max_age_seconds\":{max_age},\"expires_at\":{expires},\
             \"targets\":{{\"index.html\":{{\"sha256\":\"{}\",\"size\":3}}}},\
             \"signatures\":[{{\"key_id\":\"00\",\"sig\":\"{}\"}}]}}",
            "a".repeat(64),
            "b".repeat(128)
        )
        .into_bytes()
    }

    #[test]
    fn anti_freeze_rejects_old_issuance_despite_future_expiry() {
        let now = 1_800_000_000;
        // Issued 2h ago, max_age 1h, expires far future: frozen mirror.
        let m = manifest_json(now - 7200, 3600, now + 86400);
        let err = parse_and_verify(&m, &[], 1, now, 0).unwrap_err();
        assert!(err.contains("anti-freeze"), "{err}");
    }

    #[test]
    fn freshness_and_policy_caps() {
        let now = 1_800_000_000;
        // Fresh but unsigned-by-trusted-key: reaches threshold check.
        let m = manifest_json(now - 60, 3600, now + 3540);
        let err = parse_and_verify(&m, &[], 1, now, 0).unwrap_err();
        assert!(err.contains("threshold"), "{err}");
        // max_age beyond 7d policy cap.
        let m = manifest_json(now - 60, MAX_AGE_POLICY_CAP + 1, now + 60);
        assert!(parse_and_verify(&m, &[], 1, now, 0)
            .unwrap_err()
            .contains("policy cap"));
        // Rollback.
        let m = manifest_json(now - 60, 3600, now + 3540);
        assert!(parse_and_verify(&m, &[], 1, now, 1)
            .unwrap_err()
            .contains("rollback"));
        // Future issuance beyond skew.
        let m = manifest_json(now + 3600, 3600, now + 7200);
        assert!(parse_and_verify(&m, &[], 1, now, 0)
            .unwrap_err()
            .contains("future"));
    }
}
