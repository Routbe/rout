//! #367 OpenPGP v4+v6 packet layer (RFC 4880 / RFC 9580), parse-only.
//! Fingerprints: v4 = SHA-1(0x99||len16||body), v6 = SHA-256(0x9B||len32||body).
//! Partial body lengths rejected for key/session packets (fail closed);
//! armor CRC-24 verified. No secret-key material is ever accepted here.
use crate::hash::{hex, sha1, sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgpError {
    Truncated,
    BadHeader,
    PartialLength,
    UnsupportedVersion(u8),
    BadArmor,
    CrcMismatch,
    SecretKeyRefused,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub tag: u8,
    pub body: Vec<u8>,
}

pub fn parse_packets(mut data: &[u8]) -> Result<Vec<Packet>, PgpError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let b0 = data[0];
        if b0 & 0x80 == 0 {
            return Err(PgpError::BadHeader);
        }
        let (tag, mut rest) = if b0 & 0x40 != 0 {
            // new format
            (b0 & 0x3f, &data[1..])
        } else {
            // old format
            let tag = (b0 >> 2) & 0x0f;
            let lt = b0 & 0x03;
            let (len, used): (usize, usize) = match lt {
                0 => {
                    if data.len() < 2 {
                        return Err(PgpError::Truncated);
                    }
                    (data[1] as usize, 2)
                }
                1 => {
                    if data.len() < 3 {
                        return Err(PgpError::Truncated);
                    }
                    (u16::from_be_bytes([data[1], data[2]]) as usize, 3)
                }
                2 => {
                    if data.len() < 5 {
                        return Err(PgpError::Truncated);
                    }
                    (
                        u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize,
                        5,
                    )
                }
                _ => return Err(PgpError::PartialLength), // indeterminate length
            };
            if data.len() < used + len {
                return Err(PgpError::Truncated);
            }
            out.push(Packet {
                tag,
                body: data[used..used + len].to_vec(),
            });
            data = &data[used + len..];
            continue;
        };
        if rest.is_empty() {
            return Err(PgpError::Truncated);
        }
        let l0 = rest[0];
        let (len, used): (usize, usize) = if l0 < 192 {
            (l0 as usize, 1)
        } else if l0 <= 223 {
            if rest.len() < 2 {
                return Err(PgpError::Truncated);
            }
            (((l0 as usize - 192) << 8) + rest[1] as usize + 192, 2)
        } else if l0 == 255 {
            if rest.len() < 5 {
                return Err(PgpError::Truncated);
            }
            (
                u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize,
                5,
            )
        } else {
            return Err(PgpError::PartialLength);
        }; // 224..=254 partial
        rest = &rest[used..];
        if rest.len() < len {
            return Err(PgpError::Truncated);
        }
        out.push(Packet {
            tag,
            body: rest[..len].to_vec(),
        });
        data = &rest[len..];
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub version: u8,
    pub created: u32,
    pub algo: u8,
    pub fingerprint: String,
    pub is_subkey: bool,
}
pub fn key_info(p: &Packet) -> Result<KeyInfo, PgpError> {
    if p.tag == 5 || p.tag == 7 {
        return Err(PgpError::SecretKeyRefused);
    }
    if p.tag != 6 && p.tag != 14 {
        return Err(PgpError::BadHeader);
    }
    if p.body.len() < 6 {
        return Err(PgpError::Truncated);
    }
    let version = p.body[0];
    let created = u32::from_be_bytes(p.body[1..5].try_into().unwrap());
    let fingerprint = match version {
        4 => {
            let mut m = vec![0x99u8];
            m.extend_from_slice(&(p.body.len() as u16).to_be_bytes());
            m.extend_from_slice(&p.body);
            hex(&sha1(&m))
        }
        6 => {
            if p.body.len() < 10 {
                return Err(PgpError::Truncated);
            }
            // v6: version||created||algo||key-material-len32||material||... fingerprint over 0x9B||len32||body
            let mut m = vec![0x9bu8];
            m.extend_from_slice(&(p.body.len() as u32).to_be_bytes());
            m.extend_from_slice(&p.body);
            hex(&sha256(&m))
        }
        v => return Err(PgpError::UnsupportedVersion(v)),
    };
    Ok(KeyInfo {
        version,
        created,
        algo: p.body[5],
        fingerprint,
        is_subkey: p.tag == 14,
    })
}

/// Session-key / data packet header classification, v4-era and v6 (RFC 9580).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionPacket {
    SkeskV4,
    SkeskV6,
    PkeskV3,
    PkeskV6,
    SeipdV1,
    SeipdV2,
    AeadV1,
    Other(u8),
}
pub fn classify(p: &Packet) -> Result<SessionPacket, PgpError> {
    if p.body.is_empty() {
        return Err(PgpError::Truncated);
    }
    Ok(match (p.tag, p.body[0]) {
        (3, 4) => SessionPacket::SkeskV4,
        (3, 6) => SessionPacket::SkeskV6,
        (1, 3) => SessionPacket::PkeskV3,
        (1, 6) => SessionPacket::PkeskV6,
        (18, 1) => SessionPacket::SeipdV1,
        (18, 2) => SessionPacket::SeipdV2,
        // tag 20 AEAD v1: version||cipher(7/8/9)||aead(1..3)||chunk-size
        (20, 1)
            if p.body.len() >= 4
                && (7..=9).contains(&p.body[1])
                && (1..=3).contains(&p.body[2]) =>
        {
            SessionPacket::AeadV1
        }
        (3, v) | (1, v) | (18, v) | (20, v) => return Err(PgpError::UnsupportedVersion(v)),
        (t, _) => SessionPacket::Other(t),
    })
}

pub fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xB704CE;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x1000000 != 0 {
                crc ^= 0x1864CFB;
            }
        }
    }
    crc & 0xFFFFFF
}
fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
pub fn b64_decode(s: &str) -> Result<Vec<u8>, PgpError> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return Err(PgpError::BadArmor);
        }
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
            } else {
                vals[i] = b64_val(c).ok_or(PgpError::BadArmor)?;
            }
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}
/// Decode ASCII armor, verifying CRC-24 when present (absent CRC = RFC 9580 style, accepted but flagged).
pub fn dearmor(text: &str) -> Result<(Vec<u8>, bool), PgpError> {
    let mut b64 = String::new();
    let mut crc: Option<u32> = None;
    let mut in_body = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_body = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if !in_body
            || line.is_empty()
            || line.contains(':') && !line.starts_with('=') && b64.is_empty()
        {
            continue;
        }
        if let Some(c) = line.strip_prefix('=') {
            let raw = b64_decode(c)?;
            if raw.len() != 3 {
                return Err(PgpError::BadArmor);
            }
            crc = Some(((raw[0] as u32) << 16) | ((raw[1] as u32) << 8) | raw[2] as u32);
        } else {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return Err(PgpError::BadArmor);
    }
    let data = b64_decode(&b64)?;
    match crc {
        Some(c) if c != crc24(&data) => Err(PgpError::CrcMismatch),
        Some(_) => Ok((data, true)),
        None => Ok((data, false)),
    }
}
