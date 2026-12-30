//! Deterministic CBOR (RFC 8949 §4.2 core deterministic encoding) for
//! the ROUT CDDL schemas, plus the golden-vector set that pins the wire
//! format. Rules enforced on encode AND decode (decode is strict:
//! non-canonical input rejects, it is never "helpfully" accepted):
//! shortest-form integers/lengths, definite lengths only, map keys
//! sorted by encoded bytes and unique, no floats, no tags, no
//! indefinite lengths, UTF-8 text only, nesting depth cap, trailing
//! bytes reject.
//!
//! The CDDL itself lives in `docs/tier-omega-20261230/rout.cddl`;
//! [`GOLDEN`] mirrors `golden-vectors.txt` there and tests assert both
//! directions (value -> hex, hex -> value) plus RFC 8949 Appendix A
//! examples.

use crate::hash::{hex, unhex};

/// CBOR value subset used by ROUT schemas. No floats/tags by design.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Unsigned integer (major 0).
    Uint(u64),
    /// Negative integer, stored as the encoded argument n for -1-n.
    Neg(u64),
    /// Byte string (major 2).
    Bytes(Vec<u8>),
    /// Text string (major 3).
    Text(String),
    /// Array (major 4).
    Array(Vec<Value>),
    /// Map (major 5); keys must encode-sort uniquely.
    Map(Vec<(Value, Value)>),
    /// false / true (major 7, 20/21).
    Bool(bool),
    /// null (major 7, 22).
    Null,
}

/// Maximum nesting depth on decode (stack-exhaustion guard).
pub const MAX_DEPTH: usize = 32;
/// Maximum input size on decode.
pub const MAX_INPUT: usize = 1 << 20;

fn head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let mt = major << 5;
    if arg < 24 {
        out.push(mt | u8::try_from(arg).unwrap());
    } else if arg <= 255 {
        out.push(mt | 0x18);
        out.push(u8::try_from(arg).unwrap());
    } else if arg <= 65_535 {
        out.push(mt | 0x19);
        out.extend_from_slice(&u16::try_from(arg).unwrap().to_be_bytes());
    } else if arg <= 4_294_967_295 {
        out.push(mt | 0x1a);
        out.extend_from_slice(&u32::try_from(arg).unwrap().to_be_bytes());
    } else {
        out.push(mt | 0x1b);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Encode deterministically. Map keys are sorted by their encoded
/// bytes; duplicate keys are an error, not a silent overwrite.
pub fn encode(v: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    encode_into(v, &mut out, 0)?;
    Ok(out)
}

fn encode_into(v: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("nesting too deep".into());
    }
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Neg(n) => head(out, 1, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out, depth + 1)?;
            }
        }
        Value::Map(pairs) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(pairs.len());
            for (k, val) in pairs {
                encoded.push((encode(k)?, encode(val)?));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for w in encoded.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err("duplicate map key".into());
                }
            }
            head(out, 5, pairs.len() as u64);
            for (k, val) in encoded {
                out.extend_from_slice(&k);
                out.extend_from_slice(&val);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Decoder<'_> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("unexpected end of input")?;
        self.pos += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or("unexpected end of input")?;
        self.pos = end;
        Ok(s)
    }
    fn arg(&mut self, ai: u8) -> Result<u64, String> {
        // Shortest-form enforcement: a wider form than needed rejects.
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => {
                let v = u64::from(self.byte()?);
                if v < 24 {
                    return Err("non-shortest-form argument".into());
                }
                Ok(v)
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.take(2)?.try_into().unwrap()));
                if v <= 0xff {
                    return Err("non-shortest-form argument".into());
                }
                Ok(v)
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.take(4)?.try_into().unwrap()));
                if v <= 0xffff {
                    return Err("non-shortest-form argument".into());
                }
                Ok(v)
            }
            27 => {
                let v = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
                if v <= 0xffff_ffff {
                    return Err("non-shortest-form argument".into());
                }
                Ok(v)
            }
            31 => Err("indefinite length rejected".into()),
            _ => Err(format!("reserved additional information {ai}")),
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("nesting too deep".into());
        }
        let first = self.byte()?;
        let (major, ai) = (first >> 5, first & 31);
        match major {
            0 => Ok(Value::Uint(self.arg(ai)?)),
            1 => Ok(Value::Neg(self.arg(ai)?)),
            2 => {
                let n = usize::try_from(self.arg(ai)?).map_err(|_| "length overflow")?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = usize::try_from(self.arg(ai)?).map_err(|_| "length overflow")?;
                let raw = self.take(n)?;
                let s = std::str::from_utf8(raw).map_err(|_| "invalid UTF-8 in text string")?;
                Ok(Value::Text(s.to_string()))
            }
            4 => {
                let n = usize::try_from(self.arg(ai)?).map_err(|_| "length overflow")?;
                if n > MAX_INPUT {
                    return Err("array length implausible".into());
                }
                let mut items = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let n = usize::try_from(self.arg(ai)?).map_err(|_| "length overflow")?;
                if n > MAX_INPUT {
                    return Err("map length implausible".into());
                }
                let mut pairs = Vec::with_capacity(n.min(1024));
                let mut prev_key: Option<Vec<u8>> = None;
                for _ in 0..n {
                    let key_start = self.pos;
                    let k = self.value(depth + 1)?;
                    let key_bytes = self.buf[key_start..self.pos].to_vec();
                    if let Some(prev) = &prev_key {
                        if key_bytes <= *prev {
                            return Err("map keys not in deterministic order or duplicated".into());
                        }
                    }
                    prev_key = Some(key_bytes);
                    let v = self.value(depth + 1)?;
                    pairs.push((k, v));
                }
                Ok(Value::Map(pairs))
            }
            6 => Err("tags rejected in ROUT profile".into()),
            _ => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                25..=27 => Err("floats rejected in ROUT profile".into()),
                _ => Err(format!("unsupported simple value {ai}")),
            },
        }
    }
}

/// Strictly decode one deterministic CBOR item; trailing bytes reject.
pub fn decode(buf: &[u8]) -> Result<Value, String> {
    if buf.len() > MAX_INPUT {
        return Err("input too large".into());
    }
    let mut d = Decoder { buf, pos: 0 };
    let v = d.value(0)?;
    if d.pos != buf.len() {
        return Err("trailing bytes after CBOR item".into());
    }
    // Canonical round-trip: re-encoding must reproduce the input.
    if encode(&v)? != buf {
        return Err("non-canonical encoding".into());
    }
    Ok(v)
}

/// One golden vector: name, value, expected hex.
pub struct Golden {
    /// Vector name (matches `golden-vectors.txt`).
    pub name: &'static str,
    /// Expected lowercase hex.
    pub hex: &'static str,
}

/// Build the golden values (function because `Value` owns data).
#[must_use]
pub fn golden_values() -> Vec<(&'static str, Value, &'static str)> {
    vec![
        ("uint-0", Value::Uint(0), "00"),
        ("uint-23", Value::Uint(23), "17"),
        ("uint-24", Value::Uint(24), "1818"),
        ("uint-1000", Value::Uint(1000), "1903e8"),
        ("neg--1", Value::Neg(0), "20"),
        ("neg--1000", Value::Neg(999), "3903e7"),
        ("text-ietf", Value::Text("IETF".into()), "6449455446"),
        (
            "array-123",
            Value::Array(vec![Value::Uint(1), Value::Uint(2), Value::Uint(3)]),
            "83010203",
        ),
        (
            "map-a1-b23",
            Value::Map(vec![
                (Value::Text("a".into()), Value::Uint(1)),
                (
                    Value::Text("b".into()),
                    Value::Array(vec![Value::Uint(2), Value::Uint(3)]),
                ),
            ]),
            "a26161016162820203",
        ),
        ("bool-true", Value::Bool(true), "f5"),
        ("bool-false", Value::Bool(false), "f4"),
        ("null", Value::Null, "f6"),
        // ROUT profile object: {"v":1,"kind":"attestation","seq":42}
        // Keys sort by encoded bytes: "v"(6176) < "seq"(63736571)
        // < "kind"(646b696e64).
        (
            "rout-attestation-head",
            Value::Map(vec![
                (Value::Text("v".into()), Value::Uint(1)),
                (Value::Text("seq".into()), Value::Uint(42)),
                (
                    Value::Text("kind".into()),
                    Value::Text("attestation".into()),
                ),
            ]),
            "a361760163736571182a646b696e646b6174746573746174696f6e",
        ),
    ]
}

/// Verify every golden vector both directions; returns count checked.
pub fn verify_golden() -> Result<usize, String> {
    let mut n = 0;
    for (name, value, expect_hex) in golden_values() {
        let encoded = encode(&value)?;
        if hex(&encoded) != expect_hex {
            return Err(format!(
                "{name}: encode {} != golden {expect_hex}",
                hex(&encoded)
            ));
        }
        let decoded = decode(&unhex(expect_hex)?)?;
        if decoded != value {
            return Err(format!("{name}: decode mismatch"));
        }
        n += 1;
    }
    Ok(n)
}
