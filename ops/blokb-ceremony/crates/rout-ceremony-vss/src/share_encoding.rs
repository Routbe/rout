//! Steel-plate share encoding: one Feldman share as TWO BIP350
//! Bech32m strings, never one long string.
//!
//! Why the split is a correctness fix, not cosmetics: the Bech32(m)
//! BCH checksum only guarantees detection of up to 4 character
//! errors for strings of at most 90 characters (BIP173/BIP350
//! length limit). A single 138-character share string is outside
//! that guarantee: a stamping/transcription error could pass the
//! checksum undetected. Each chunk here is 76 characters
//! (<= 80 by design, <= 90 for the BIP350 guarantee), so the
//! 4-error detection guarantee applies to each half separately.
//!
//! Shape (fixed for the 32-byte root seed = 2 Feldman limbs;
//! other seed lengths are rejected, they need a new version and
//! new plate geometry, never a silent stretch of this format):
//!
//! ```text
//! chunk A: ROUTA1<64 data chars><6 checksum chars>   (76 total)
//! chunk B: ROUTB1<64 data chars><6 checksum chars>   (76 total)
//! ```
//!
//! Each chunk has its own HRP (`routa` / `routb`, the index is in
//! the HRP), its own BIP350 checksum (constant `0x2bc830a3`, not
//! the BIP173 Bech32 constant `1`), and a 40-byte payload:
//!
//! ```text
//! [0]     version = 0x01
//! [1]     share x (1..=32)
//! [2]     chunk: 0x20 = chunk 0 of 2, 0x21 = chunk 1 of 2
//! [3]     shape: (k << 4) | limb_count, limb_count = 2, k >= 2
//! [4..8]  dealing tag: first 4 bytes of
//!         SHA-256("ROUT-VSS-STEEL-TAG-V1" || k || limbs || x ||
//!                 all commitment bytes, limb-major)
//! [8..40] one limb scalar y[chunk] (canonical Ristretto scalar)
//! ```
//!
//! 40 bytes regroup 8->5 bits into exactly 64 characters with no
//! padding bits, so there is no padding ambiguity to police.
//! Chunk A carries limb 0, chunk B limb 1.
//!
//! The 4-byte tag is a mix-up guard only: halves from different
//! dealings or different shares refuse to combine. It is NOT the
//! security boundary (32 bits, accidental-mix-up grade). The
//! boundary is `decode_and_verify`, which recomputes the tag and
//! runs the Feldman equation against the published commitments.
//! A plate is only accepted through that gate.
//!
//! Case: the encoder emits UPPERCASE (steel stamps, and BIP173
//! explicitly allows all-uppercase; the checksum is computed over
//! the lowercase HRP). The decoder accepts all-upper or all-lower
//! per chunk and rejects mixed case, per BIP173.
//!
//! No new dependency: BIP350 is ~60 lines and is implemented here
//! directly, cross-checked against an independent reference
//! implementation's test vector in `tests/share_encoding.rs`.

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha256};

use crate::feldman::{verify_share, Commitments, Error as FeldmanError, Share, MAX_SHARES};

pub const VERSION: u8 = 0x01;
pub const LIMBS: usize = 2;
pub const PAYLOAD_LEN: usize = 40;
pub const CHUNK_LEN: usize = 76;
/// Design ceiling per chunk. 76 <= 80 <= 90 (BIP350 guarantee).
pub const CHUNK_LEN_MAX: usize = 80;
pub const HRP: [&str; 2] = ["routa", "routb"];

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const TAG_DOMAIN: &[u8] = b"ROUT-VSS-STEEL-TAG-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Share/commitments do not fit the fixed steel format
    /// (limb count != 2, k < 2, bad x, malformed commitments).
    BadShape,
    /// Share does not verify against the commitments; the encoder
    /// refuses to stamp an unverified share, and
    /// `decode_and_verify` refuses to accept one.
    ForgedShare,
    BadLength,
    MixedCase,
    BadSeparator,
    BadHrp,
    /// Character outside the Bech32 charset in the data part
    /// (this includes `1`, `b`, `i`, `o`, which the charset
    /// deliberately excludes).
    BadCharset,
    /// BIP350 checksum mismatch. A BIP173 Bech32-checksummed
    /// string lands here too: wrong constant, rejected.
    BadChecksum,
    /// Checksum-valid payload with invalid fields (version,
    /// x, chunk byte, shape byte, non-canonical scalar).
    BadPayload,
    /// The two chunks do not belong together (x, k or tag differ).
    ChunkMismatch,
    /// Same chunk supplied twice (A+A or B+B).
    DuplicateChunk,
}

impl From<FeldmanError> for Error {
    fn from(e: FeldmanError) -> Self {
        match e {
            FeldmanError::ForgedShare => Error::ForgedShare,
            _ => Error::BadShape,
        }
    }
}

/// A decoded steel share plus the metadata the plate carries.
/// `tag` must still be checked against the commitments
/// (`decode_and_verify` does both checks; plain `decode` is for
/// transcription feedback only, never for acceptance).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub share: Share,
    pub k: u8,
    pub tag: [u8; 4],
}

fn dealing_tag(share_x: u8, commitments: &Commitments) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(TAG_DOMAIN);
    h.update([commitments.k, commitments.limbs.len() as u8, share_x]);
    for row in &commitments.limbs {
        for point in row {
            h.update(point);
        }
    }
    let digest = h.finalize();
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&digest[..4]);
    tag
}

fn check_shape(share: &Share, commitments: &Commitments) -> Result<(), Error> {
    if share.x == 0 || share.x > MAX_SHARES {
        return Err(Error::BadShape);
    }
    if share.y.len() != LIMBS || commitments.limbs.len() != LIMBS {
        return Err(Error::BadShape);
    }
    // k = 1 would make the share the secret itself; never stamp it.
    if commitments.k < 2 || commitments.k > 15 {
        return Err(Error::BadShape);
    }
    if commitments
        .limbs
        .iter()
        .any(|row| row.len() != commitments.k as usize)
    {
        return Err(Error::BadShape);
    }
    Ok(())
}

/// Encode one verified share as the two uppercase Bech32m chunks
/// to stamp, `[A, B]`, 76 characters each. Fails closed: a share
/// that does not satisfy the Feldman equation against
/// `commitments` is never encoded.
pub fn encode(share: &Share, commitments: &Commitments) -> Result<[String; 2], Error> {
    check_shape(share, commitments)?;
    verify_share(share, commitments)?;
    let tag = dealing_tag(share.x, commitments);
    let mut out = [String::new(), String::new()];
    for chunk in 0..2 {
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[0] = VERSION;
        payload[1] = share.x;
        payload[2] = 0x20 | chunk as u8;
        payload[3] = (commitments.k << 4) | LIMBS as u8;
        payload[4..8].copy_from_slice(&tag);
        payload[8..].copy_from_slice(&share.y[chunk]);
        out[chunk] = bech32m_encode(HRP[chunk], &payload);
        debug_assert_eq!(out[chunk].len(), CHUNK_LEN);
    }
    Ok(out)
}

struct ParsedChunk {
    index: usize,
    x: u8,
    k: u8,
    tag: [u8; 4],
    y: [u8; 32],
}

fn parse_chunk(s: &str) -> Result<ParsedChunk, Error> {
    if s.len() != CHUNK_LEN || !s.is_ascii() {
        return Err(Error::BadLength);
    }
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(Error::MixedCase);
    }
    let lower = s.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    // Separator is the LAST '1'; the data charset excludes '1',
    // so a valid chunk has exactly one, at position 5.
    let sep = bytes
        .iter()
        .rposition(|&b| b == b'1')
        .ok_or(Error::BadSeparator)?;
    if sep != 5 {
        return Err(Error::BadSeparator);
    }
    let hrp = &lower[..sep];
    let index = match hrp {
        "routa" => 0,
        "routb" => 1,
        _ => return Err(Error::BadHrp),
    };
    let mut values = Vec::with_capacity(CHUNK_LEN - sep - 1);
    for &b in &bytes[sep + 1..] {
        let v = CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or(Error::BadCharset)?;
        values.push(v as u8);
    }
    if values.len() != 70 {
        return Err(Error::BadLength);
    }
    if polymod(&hrp_expand(hrp), &values) != BECH32M_CONST {
        return Err(Error::BadChecksum);
    }
    let payload = regroup_5_to_8(&values[..64]).ok_or(Error::BadPayload)?;
    if payload.len() != PAYLOAD_LEN {
        return Err(Error::BadPayload);
    }
    if payload[0] != VERSION {
        return Err(Error::BadPayload);
    }
    let x = payload[1];
    if x == 0 || x > MAX_SHARES {
        return Err(Error::BadPayload);
    }
    // Chunk byte must agree with the HRP index: relabelling a
    // half (or stamping the wrong HRP) is caught here even if a
    // checksum were recomputed over the wrong HRP.
    if payload[2] != 0x20 | index as u8 {
        return Err(Error::BadPayload);
    }
    let k = payload[3] >> 4;
    if k < 2 || payload[3] & 0x0f != LIMBS as u8 {
        return Err(Error::BadPayload);
    }
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&payload[4..8]);
    let mut y = [0u8; 32];
    y.copy_from_slice(&payload[8..]);
    // Canonical scalar only: a checksum-valid string carrying a
    // non-canonical y is malformed, not a share.
    if Scalar::from_canonical_bytes(y).is_none().into() {
        return Err(Error::BadPayload);
    }
    Ok(ParsedChunk {
        index,
        x,
        k,
        tag,
        y,
    })
}

/// Decode the two chunks (either order; the HRP index decides).
/// Transcription feedback only: acceptance requires
/// `decode_and_verify`.
pub fn decode(a: &str, b: &str) -> Result<Decoded, Error> {
    let first = parse_chunk(a)?;
    let second = parse_chunk(b)?;
    if first.index == second.index {
        return Err(Error::DuplicateChunk);
    }
    let (chunk_a, chunk_b) = if first.index == 0 {
        (first, second)
    } else {
        (second, first)
    };
    if chunk_a.x != chunk_b.x || chunk_a.k != chunk_b.k || chunk_a.tag != chunk_b.tag {
        return Err(Error::ChunkMismatch);
    }
    Ok(Decoded {
        share: Share {
            x: chunk_a.x,
            y: alloc::vec![chunk_a.y, chunk_b.y],
        },
        k: chunk_a.k,
        tag: chunk_a.tag,
    })
}

/// The acceptance gate for a read-back plate: decode, recompute
/// the dealing tag from the published commitments, and verify
/// the Feldman equation. All three must pass.
pub fn decode_and_verify(a: &str, b: &str, commitments: &Commitments) -> Result<Decoded, Error> {
    let decoded = decode(a, b)?;
    if decoded.k != commitments.k || commitments.limbs.len() != LIMBS {
        return Err(Error::BadShape);
    }
    if decoded.tag != dealing_tag(decoded.share.x, commitments) {
        return Err(Error::ChunkMismatch);
    }
    verify_share(&decoded.share, commitments)?;
    Ok(decoded)
}

// --- BIP173/BIP350 primitives -------------------------------------------

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    out.extend(hrp.bytes().map(|b| b >> 5));
    out.push(0);
    out.extend(hrp.bytes().map(|b| b & 31));
    out
}

fn polymod(hrp_expanded: &[u8], values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in hrp_expanded.iter().chain(values.iter()) {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
        for (i, gen) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= gen;
            }
        }
    }
    chk
}

fn regroup_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 8 / 5 + 1);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

fn regroup_5_to_8(values: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &v in values {
        if v >= 32 {
            return None;
        }
        acc = (acc << 5) | v as u32;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Exact-length format: 64 values = 320 bits = 40 bytes, so any
    // leftover bits mean the length was wrong; never pad-accept.
    if bits != 0 {
        return None;
    }
    Some(out)
}

fn bech32m_encode(hrp: &str, payload: &[u8]) -> String {
    let data = regroup_8_to_5(payload);
    let mut with_zero_checksum = data.clone();
    with_zero_checksum.extend_from_slice(&[0u8; 6]);
    let pm = polymod(&hrp_expand(hrp), &with_zero_checksum) ^ BECH32M_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for v in data {
        out.push(CHARSET[v as usize] as char);
    }
    for i in 0..6 {
        let v = ((pm >> (5 * (5 - i))) & 31) as usize;
        out.push(CHARSET[v] as char);
    }
    out.to_ascii_uppercase()
}

// --- Steel plate geometry (spec/STEEL-PLATE.md) -------------------------
//
// Integer tenths/hundredths of a millimetre, no floats: the spec
// numbers and the code constants cannot drift apart silently.

/// Chosen plate: 150 x 90 x 3 mm. 140 x 80 x 3 mm fails the
/// edge-margin criterion at the maximum stamp pitch (see test).
pub const PLATE_W_TENTHS_MM: u32 = 1500;
pub const PLATE_H_TENTHS_MM: u32 = 900;
pub const PLATE_THICKNESS_TENTHS_MM: u32 = 30;
pub const REJECTED_PLATE_W_TENTHS_MM: u32 = 1400;
/// Stamp pitch (centre-to-centre) range, tenths of mm.
pub const PITCH_MIN_TENTHS_MM: u32 = 33;
pub const PITCH_NOMINAL_TENTHS_MM: u32 = 34;
pub const PITCH_MAX_TENTHS_MM: u32 = 35;
/// Assumed maximum glyph width of a 3 mm stamp set, tenths of mm.
/// Verify against the actual set on scrap; if wider, recompute
/// with `edge_margin_hundredths_mm` before ordering/stamping.
pub const GLYPH_W_MAX_TENTHS_MM: u32 = 22;
pub const GLYPH_H_TENTHS_MM: u32 = 30;
/// Minimum glyph-edge-to-plate-edge margin, hundredths of mm.
pub const EDGE_MARGIN_MIN_HUNDREDTHS_MM: u32 = 800;
/// Characters per stamped line: each 76-char chunk is two lines.
pub const CHARS_PER_LINE: usize = 38;
/// Y centres of the six stamped lines from the top edge, tenths
/// of mm: header, A1, A2, B1, B2, tag footer.
pub const LINE_Y_CENTRES_TENTHS_MM: [u32; 6] = [140, 280, 360, 520, 600, 740];

/// Glyph-edge margin on each side for a `CHARS_PER_LINE` line,
/// in hundredths of a millimetre.
pub fn edge_margin_hundredths_mm(plate_w_tenths_mm: u32, pitch_tenths_mm: u32) -> u32 {
    let span_tenths = (CHARS_PER_LINE as u32 - 1) * pitch_tenths_mm + GLYPH_W_MAX_TENTHS_MM;
    // (plate - span) / 2, converted tenths -> hundredths.
    (plate_w_tenths_mm - span_tenths) * 10 / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plate_geometry_150_passes_140_fails_at_max_pitch() {
        // 38 chars, span of centres = 37 * pitch.
        assert_eq!(edge_margin_hundredths_mm(1500, 33), 1285); // 12.85 mm
        assert_eq!(edge_margin_hundredths_mm(1500, 34), 1100); // 11.00 mm
        assert_eq!(edge_margin_hundredths_mm(1500, 35), 915); //   9.15 mm
        assert_eq!(edge_margin_hundredths_mm(1400, 33), 785); //   7.85 mm
        assert_eq!(edge_margin_hundredths_mm(1400, 34), 600); //   6.00 mm
        assert_eq!(edge_margin_hundredths_mm(1400, 35), 415); //   4.15 mm
        for pitch in [
            PITCH_MIN_TENTHS_MM,
            PITCH_NOMINAL_TENTHS_MM,
            PITCH_MAX_TENTHS_MM,
        ] {
            assert!(
                edge_margin_hundredths_mm(PLATE_W_TENTHS_MM, pitch)
                    >= EDGE_MARGIN_MIN_HUNDREDTHS_MM,
                "150 mm plate must keep >= 8 mm edge margin at pitch {pitch}"
            );
        }
        assert!(
            edge_margin_hundredths_mm(REJECTED_PLATE_W_TENTHS_MM, PITCH_MAX_TENTHS_MM)
                < EDGE_MARGIN_MIN_HUNDREDTHS_MM,
            "140 mm plate fails the margin criterion at max pitch"
        );
        // Vertical: first/last line glyph edges keep >= 8 mm too.
        let top_edge = LINE_Y_CENTRES_TENTHS_MM[0] - GLYPH_H_TENTHS_MM / 2;
        let bottom_edge = PLATE_H_TENTHS_MM - (LINE_Y_CENTRES_TENTHS_MM[5] + GLYPH_H_TENTHS_MM / 2);
        assert_eq!(top_edge, 125); // 12.5 mm
        assert_eq!(bottom_edge, 145); // 14.5 mm
        assert_eq!(CHUNK_LEN, 2 * CHARS_PER_LINE);
        const { assert!(CHUNK_LEN <= CHUNK_LEN_MAX && CHUNK_LEN_MAX <= 90) };
    }

    #[test]
    fn checksum_valid_but_bad_payload_rejected() {
        // Craft checksum-valid strings with broken payload fields
        // through the internal encoder: the decoder must reject
        // them on payload grounds, not checksum grounds.
        let good = {
            let mut p = [0u8; PAYLOAD_LEN];
            p[0] = VERSION;
            p[1] = 3;
            p[2] = 0x20;
            p[3] = 0x22;
            p[4..8].copy_from_slice(&[1, 2, 3, 4]);
            p
        };
        let good_b = {
            let mut p = good;
            p[2] = 0x21;
            bech32m_encode(HRP[1], &p)
        };
        let cases: [(&str, [u8; PAYLOAD_LEN]); 5] = [
            ("version", {
                let mut p = good;
                p[0] = 0x02;
                p
            }),
            ("x=0", {
                let mut p = good;
                p[1] = 0;
                p
            }),
            ("chunk byte vs HRP", {
                let mut p = good;
                p[2] = 0x21; // stamped under HRP routa
                p
            }),
            ("k=1", {
                let mut p = good;
                p[3] = 0x12;
                p
            }),
            ("non-canonical scalar", {
                let mut p = good;
                p[8..].copy_from_slice(&[0xff; 32]);
                p
            }),
        ];
        for (name, payload) in cases {
            let a = bech32m_encode(HRP[0], &payload);
            assert_eq!(decode(&a, &good_b), Err(Error::BadPayload), "case {name}");
        }
    }
}
