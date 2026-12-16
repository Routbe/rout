//! Differential fuzz: production CBOR attestation gate
//! (`rout_parsers::parse(KIND_CBOR_ATTESTATION)`, the exact guest
//! compiled into the parser-sandbox WASM) vs an independently
//! structured strict-CBOR decoder + attestation-shape checker in
//! this target. Accept/reject must agree (inside the item/depth
//! budget guard below, where the guest's double-count of the
//! attStmt head cannot bite), and anything accepted must
//! re-encode canonically to the identical bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_parsers::{parse, ACCEPT, KIND_CBOR_ATTESTATION};

#[derive(Debug, PartialEq)]
enum V {
    Uint(u64),
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<V>),
    Map(Vec<(V, V)>),
    Simple(u64),
}

struct R<'a> {
    b: &'a [u8],
    pos: usize,
    items: usize,
    max_depth: usize,
}

impl R<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.b.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    fn head(&mut self) -> Option<(u8, u64)> {
        self.items += 1;
        let first = *self.take(1)?.first()?;
        let (major, info) = (first >> 5, first & 0x1f);
        if major == 6 {
            return None;
        }
        let arg = match info {
            0..=23 => info as u64,
            24 => {
                let v = *self.take(1)?.first()? as u64;
                if v < 24 {
                    return None;
                }
                v
            }
            25..=27 => {
                if major == 7 {
                    return None;
                }
                let n = 1usize << (info - 24);
                let mut v = 0u64;
                for &x in self.take(n)? {
                    v = (v << 8) | x as u64;
                }
                let floor = [256u64, 65_536, 4_294_967_296][(info - 25) as usize];
                if v < floor {
                    return None;
                }
                v
            }
            _ => return None,
        };
        Some((major, arg))
    }
    fn value(&mut self, depth: usize) -> Option<V> {
        self.max_depth = self.max_depth.max(depth);
        if depth > 16 {
            return None;
        }
        let (major, arg) = self.head()?;
        Some(match major {
            0 => V::Uint(arg),
            1 => V::Nint(arg),
            2 => {
                if arg > 32 * 1024 {
                    return None;
                }
                V::Bytes(self.take(arg as usize)?.to_vec())
            }
            3 => {
                if arg > 1024 {
                    return None;
                }
                V::Text(String::from_utf8(self.take(arg as usize)?.to_vec()).ok()?)
            }
            4 => {
                if arg > 4096 {
                    return None;
                }
                let mut out = Vec::new();
                for _ in 0..arg {
                    out.push(self.value(depth + 1)?);
                }
                V::Array(out)
            }
            5 => {
                if arg > 2048 {
                    return None;
                }
                let mut out = Vec::new();
                for _ in 0..arg {
                    let k = self.value(depth + 1)?;
                    let v = self.value(depth + 1)?;
                    out.push((k, v));
                }
                V::Map(out)
            }
            7 if (20..=22).contains(&arg) => V::Simple(arg),
            _ => return None,
        })
    }
}

fn encode_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    match arg {
        0..=23 => out.push(m | arg as u8),
        24..=255 => out.extend_from_slice(&[m | 24, arg as u8]),
        256..=65_535 => {
            out.push(m | 25);
            out.extend_from_slice(&(arg as u16).to_be_bytes());
        }
        65_536..=4_294_967_295 => {
            out.push(m | 26);
            out.extend_from_slice(&(arg as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&arg.to_be_bytes());
        }
    }
}

fn encode(v: &V, out: &mut Vec<u8>) {
    match v {
        V::Uint(a) => encode_head(out, 0, *a),
        V::Nint(a) => encode_head(out, 1, *a),
        V::Bytes(b) => {
            encode_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        V::Text(t) => {
            encode_head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        V::Array(items) => {
            encode_head(out, 4, items.len() as u64);
            items.iter().for_each(|i| encode(i, out));
        }
        V::Map(pairs) => {
            encode_head(out, 5, pairs.len() as u64);
            pairs.iter().for_each(|(k, v)| {
                encode(k, out);
                encode(v, out);
            });
        }
        V::Simple(a) => encode_head(out, 7, *a),
    }
}

/// Independent attestation-shape verdict: exactly
/// {fmt: tstr(1..=32), attStmt: map, authData: bstr(37..=4096)}.
fn reference(data: &[u8]) -> Option<(V, usize, usize)> {
    if data.is_empty() || data.len() > 64 * 1024 {
        return None;
    }
    let mut r = R {
        b: data,
        pos: 0,
        items: 0,
        max_depth: 0,
    };
    let top = r.value(0)?;
    if r.pos != data.len() {
        return None;
    }
    let V::Map(pairs) = &top else { return None };
    if pairs.len() != 3 {
        return None;
    }
    let (mut fmt, mut stmt, mut auth) = (false, false, false);
    for (k, v) in pairs {
        match (k, v) {
            (V::Text(k), V::Text(s)) if k == "fmt" && !fmt => {
                if s.is_empty() || s.len() > 32 {
                    return None;
                }
                fmt = true;
            }
            (V::Text(k), V::Map(_)) if k == "attStmt" && !stmt => stmt = true,
            (V::Text(k), V::Bytes(b)) if k == "authData" && !auth => {
                if !(37..=4096).contains(&b.len()) {
                    return None;
                }
                auth = true;
            }
            _ => return None,
        }
    }
    if fmt && stmt && auth {
        Some((top, r.items, r.max_depth))
    } else {
        None
    }
}

fuzz_target!(|data: &[u8]| {
    let guest = parse(KIND_CBOR_ATTESTATION, data) == ACCEPT;
    let reference = reference(data);
    if let Some((value, items, depth)) = &reference {
        // Canonical re-encode identity for anything the strict
        // profile accepts, regardless of budget guards.
        let mut re = Vec::new();
        encode(value, &mut re);
        assert_eq!(re, data, "accepted CBOR must be canonical");
        if *items < 4000 && *depth <= 14 {
            assert!(guest, "reference accepts, guest rejects: {data:02x?}");
        }
    } else if data.len() <= 64 * 1024 {
        // Guest budgets (4096 items / depth 16) can only reject
        // more than the reference shape check, never accept what
        // the strict profile rejects.
        assert!(!guest, "guest accepts, reference rejects: {data:02x?}");
    }
});
