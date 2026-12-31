#![forbid(unsafe_code)]
//! steel.sk: a steel custodian's hybrid secret (32 B Ed25519 seed
//! + 32 B ML-DSA-65 seed) stamped as TWO 76-char Bech32m strings.
//! Closes the rc1 gap where the hybrid .sk had no stamped form.
//! Each chunk: HRP rtska/rtskb (5) + '1' + 64 data + 6 checksum
//! = 76 (<= 90, so the BIP350 4-error detection guarantee holds
//! per chunk). Payload 40 B: [ver=1, custodian, chunk, tag4,
//! seed32]; tag = first 4 B of SHA-256 over both seeds+custodian
//! (mix-up guard only, not the security boundary).
use sha2::{Digest, Sha256};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M: u32 = 0x2bc8_30a3;
pub const CHUNK_LEN: usize = 76;

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ v as u32;
        for i in 0..5 {
            if (top >> i) & 1 == 1 {
                chk ^= GEN[i];
            }
        }
    }
    chk
}
fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v
}
fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    let maxv = (1u32 << to) - 1;
    for &b in data {
        acc = (acc << from) | b as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}
fn encode_chunk(hrp: &str, payload: &[u8; 40]) -> String {
    let data = convert_bits(payload, 8, 5, false).expect("40B = 64x5bit exact");
    assert_eq!(data.len(), 64);
    let mut vals = hrp_expand(hrp);
    vals.extend_from_slice(&data);
    vals.extend_from_slice(&[0; 6]);
    let pm = polymod(&vals) ^ BECH32M;
    let mut s = format!("{}1", hrp.to_uppercase());
    for &d in &data {
        s.push((CHARSET[d as usize] as char).to_ascii_uppercase());
    }
    for i in 0..6 {
        s.push((CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char).to_ascii_uppercase());
    }
    assert_eq!(s.len(), CHUNK_LEN);
    s
}
fn decode_chunk(s: &str, want_hrp: &str) -> Result<[u8; 40], String> {
    if s.len() != CHUNK_LEN {
        return Err(format!("chunk len {} != 76", s.len()));
    }
    if s != s.to_uppercase() && s != s.to_lowercase() {
        return Err("mixed case".into());
    }
    let lower = s.to_lowercase();
    let (hrp, rest) = lower.split_once('1').ok_or("no separator")?;
    if hrp != want_hrp {
        return Err(format!("hrp {hrp} != {want_hrp}"));
    }
    let mut vals = hrp_expand(hrp);
    let mut data = Vec::new();
    for c in rest.bytes() {
        let v = CHARSET.iter().position(|&x| x == c).ok_or("bad charset")? as u8;
        data.push(v);
        vals.push(v);
    }
    if polymod(&vals) != BECH32M {
        return Err("bech32m checksum".into());
    }
    let payload = convert_bits(&data[..64], 5, 8, false).ok_or("bit regroup")?;
    payload.try_into().map_err(|_| "payload len".to_string())
}
fn tag(custodian: u8, ed: &[u8; 32], ml: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(b"ROUT-STEEL-SK-V1");
    h.update([custodian]);
    h.update(ed);
    h.update(ml);
    h.finalize()[..4].try_into().unwrap()
}

/// Encode as (chunk A = Ed25519 seed, chunk B = ML-DSA-65 seed).
pub fn encode(custodian: u8, ed_seed: &[u8; 32], ml_seed: &[u8; 32]) -> (String, String) {
    let t = tag(custodian, ed_seed, ml_seed);
    let mk = |chunk: u8, seed: &[u8; 32]| {
        let mut p = [0u8; 40];
        p[0] = 1;
        p[1] = custodian;
        p[2] = chunk;
        p[3..7].copy_from_slice(&t);
        p[7..39].copy_from_slice(seed);
        p[39] = 0;
        p
    };
    (
        encode_chunk("rtska", &mk(0, ed_seed)),
        encode_chunk("rtskb", &mk(1, ml_seed)),
    )
}
pub fn decode(a: &str, b: &str) -> Result<(u8, [u8; 32], [u8; 32]), String> {
    let pa = decode_chunk(a, "rtska")?;
    let pb = decode_chunk(b, "rtskb")?;
    if pa[0] != 1 || pb[0] != 1 || pa[2] != 0 || pb[2] != 1 || pa[39] != 0 || pb[39] != 0 {
        return Err("bad payload header".into());
    }
    if pa[1] != pb[1] || pa[3..7] != pb[3..7] {
        return Err("chunk mismatch (different plate/dealing)".into());
    }
    let ed: [u8; 32] = pa[7..39].try_into().unwrap();
    let ml: [u8; 32] = pb[7..39].try_into().unwrap();
    if tag(pa[1], &ed, &ml)[..] != pa[3..7] {
        return Err("tag mismatch".into());
    }
    Ok((pa[1], ed, ml))
}
