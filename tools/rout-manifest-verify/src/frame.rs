//! Canonical binary manifest frame, schema 3 (wave2 Task B).
//!
//! Replaces the signed JSON manifest. One fixed-order frame, no
//! optional fields, no maps, no base64, no string numbers:
//!
//! ```text
//! 0    magic              8   "ROUTMF03"
//! 8    schema             u16 BE = 3
//! 10   reserved           u16 BE = 0 (non-zero refuses)
//! 12   epoch              u64 BE >= 1
//! 20   generation         u64 BE >= 1
//! 28   checkpoint_epoch   u64 BE = epoch
//! 36   prev_checkpoint    32  SHA-256 (raw)
//! 68   next_epoch_key     32  SHA-256 (raw)
//! 100  file_count         u32 BE, 1..=4096
//! 104  files[file_count]  path_len u16 BE (1..=512), path bytes,
//!                         digest 32 raw; paths strictly ascending
//!      ed_kid             len u8 (1..=128) + printable-ASCII bytes
//!      pq_kid             len u8 (1..=128) + printable-ASCII, != ed
//!      ed25519_pub        32
//!      ml_dsa_65_pub      1952        <- signed body ends here
//!      ed25519_sig        64
//!      ml_dsa_65_sig      3309        <- exact EOF, no trailing byte
//! ```
//!
//! Signed body = every byte before `ed25519_sig`. Manifest digest
//! = SHA-256(body). Ed25519 message = `rout-manifest-v3\0 || body`;
//! ML-DSA-65 message = body, context `rout-manifest-v3`.
//!
//! The parser is zero-allocation and `core`-only (no_std-style):
//! it borrows the input, validates the whole frame in one pass,
//! and hands out borrowed slices. It never allocates, never
//! recurses, and every length is checked before it is used, so a
//! hostile frame can only refuse. `encode_body` is the signer-side
//! counterpart (allocating, never called on the verify path).
#![forbid(unsafe_code)]

use crate::{refuse, Refused, ED25519_PUB_LEN, ED25519_SIG_LEN, MLDSA65_PUB_LEN, MLDSA65_SIG_LEN};

pub const MAGIC: &[u8; 8] = b"ROUTMF03";
pub const SCHEMA: u16 = 3;
pub const MAX_FILES: usize = 4096;
pub const MAX_PATH_LEN: usize = 512;
pub const MAX_KID_LEN: usize = 128;
const HEADER_LEN: usize = 104;

/// A fully validated frame borrowing the input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub epoch: u64,
    pub generation: u64,
    pub prev_checkpoint: &'a [u8; 32],
    pub next_epoch_key: &'a [u8; 32],
    pub file_count: u32,
    files_offset: usize,
    pub ed_kid: &'a [u8],
    pub pq_kid: &'a [u8],
    pub ed_pub: &'a [u8],
    pub pq_pub: &'a [u8],
    pub ed_sig: &'a [u8],
    pub pq_sig: &'a [u8],
    /// Signed body: input up to (excluding) the signatures.
    pub body: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Borrowed `(path, digest)` for file `index`, re-walking the
    /// fixed layout. The frame was validated at parse time, so
    /// this cannot fail for `index < file_count`.
    pub fn file(&self, index: u32) -> Option<(&'a [u8], &'a [u8; 32])> {
        if index >= self.file_count {
            return None;
        }
        let mut cur = Cursor {
            bytes: self.body,
            pos: self.files_offset,
        };
        let mut out = None;
        for _ in 0..=index {
            let path_len = cur.u16()? as usize;
            let path = cur.take(path_len)?;
            let digest = cur.array::<32>()?;
            out = Some((path, digest));
        }
        out
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
    fn array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(*self.array::<2>()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(*self.array::<4>()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(*self.array::<8>()?))
    }
}

/// Path gate on raw bytes: relative, no empty/dot/dotdot
/// component, printable ASCII only (no backslash, space, control
/// or non-ASCII byte). Stricter than UTF-8 paths on purpose:
/// bundle paths are ASCII, and a byte gate has no decoder in
/// the TCB and is Kani-provable over the whole frame.
pub fn check_path_bytes(path: &[u8]) -> Result<(), Refused> {
    if path.is_empty() || path.len() > MAX_PATH_LEN || path[0] == b'/' {
        return Err(refuse("unsafe file path"));
    }
    // Explicit index loop (no iterator adapters): the same code
    // Kani proves over the whole frame, and no decoder in the TCB.
    let mut component_start = 0usize;
    let mut i = 0usize;
    loop {
        if i == path.len() || path[i] == b'/' {
            let component = &path[component_start..i];
            if component.is_empty()
                || (component.len() == 1 && component[0] == b'.')
                || (component.len() == 2 && component[0] == b'.' && component[1] == b'.')
            {
                return Err(refuse("unsafe file path"));
            }
            if i == path.len() {
                return Ok(());
            }
            component_start = i + 1;
        } else if path[i] == b'\\' || !(0x21..=0x7e).contains(&path[i]) {
            return Err(refuse("unsafe file path"));
        }
        i += 1;
    }
}

pub(crate) fn check_kid(kid: &[u8]) -> Result<(), Refused> {
    if kid.is_empty() || kid.len() > MAX_KID_LEN {
        return Err(refuse("kid must be bounded printable ascii"));
    }
    let mut i = 0usize;
    while i < kid.len() {
        if !(0x21..=0x7e).contains(&kid[i]) {
            return Err(refuse("kid must be bounded printable ascii"));
        }
        i += 1;
    }
    Ok(())
}

/// Byte equality / ordering with explicit loops (no memcmp or
/// slice-Ord adapters): the exact code Kani proves whole-frame.
pub(crate) fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn bytes_le(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0usize;
    loop {
        if i == a.len() {
            return true;
        }
        if i == b.len() || a[i] > b[i] {
            return false;
        }
        if a[i] < b[i] {
            return true;
        }
        i += 1;
    }
}

/// Parse and validate one whole frame. Zero allocation: every
/// field of the result borrows `bytes`.
pub fn parse_frame(bytes: &[u8]) -> Result<Frame<'_>, Refused> {
    parse_frame_sized::<ED25519_PUB_LEN, MLDSA65_PUB_LEN, ED25519_SIG_LEN, MLDSA65_SIG_LEN>(bytes)
}

/// The parser, generic over key/signature sizes so Kani can prove
/// the whole frame end to end at scaled-down sizes, compositionally
/// (helper lemmas + nondeterministic stubs assuming only lemma
/// conclusions; see `kani_harnesses` module docs for the measured
/// CBMC timeout/OOM profile at production sizes and the exact
/// bounds proven). The code path is identical, only the four size
/// constants differ. Production sizes are covered by unit tests
/// and fuzzing.
pub(crate) fn parse_frame_sized<
    const ED_PUB: usize,
    const PQ_PUB: usize,
    const ED_SIG: usize,
    const PQ_SIG: usize,
>(
    bytes: &[u8],
) -> Result<Frame<'_>, Refused> {
    let bad = || refuse("manifest is not an exact schema-3 binary frame");
    if bytes.len() > crate::MAX_MANIFEST_BYTES || bytes.len() < HEADER_LEN + ED_SIG + PQ_SIG {
        return Err(refuse("manifest size out of bounds"));
    }
    let mut cur = Cursor { bytes, pos: 0 };
    if !bytes_eq(cur.take(8).ok_or_else(bad)?, MAGIC) {
        return Err(bad());
    }
    if cur.u16().ok_or_else(bad)? != SCHEMA || cur.u16().ok_or_else(bad)? != 0 {
        return Err(bad());
    }
    let epoch = cur.u64().ok_or_else(bad)?;
    let generation = cur.u64().ok_or_else(bad)?;
    let checkpoint_epoch = cur.u64().ok_or_else(bad)?;
    if epoch < 1 || generation < 1 || checkpoint_epoch != epoch {
        return Err(refuse(
            "epoch/generation positive and checkpoint epoch equal",
        ));
    }
    let prev_checkpoint = cur.array::<32>().ok_or_else(bad)?;
    let next_epoch_key = cur.array::<32>().ok_or_else(bad)?;
    let file_count = cur.u32().ok_or_else(bad)?;
    if file_count < 1 || file_count as usize > MAX_FILES {
        return Err(refuse("files non-empty and bounded"));
    }
    let files_offset = cur.pos;
    let mut prev_path: &[u8] = &[];
    for _ in 0..file_count {
        let path_len = cur.u16().ok_or_else(bad)? as usize;
        let path = cur.take(path_len).ok_or_else(bad)?;
        check_path_bytes(path)?;
        // Strictly ascending: duplicates and reordering refuse,
        // so one frame has exactly one encoding of its file set.
        if bytes_le(path, prev_path) {
            return Err(refuse("file paths must be strictly ascending"));
        }
        prev_path = path;
        cur.array::<32>().ok_or_else(bad)?;
    }
    let ed_kid_len = cur.u8().ok_or_else(bad)? as usize;
    let ed_kid = cur.take(ed_kid_len).ok_or_else(bad)?;
    check_kid(ed_kid)?;
    let pq_kid_len = cur.u8().ok_or_else(bad)? as usize;
    let pq_kid = cur.take(pq_kid_len).ok_or_else(bad)?;
    check_kid(pq_kid)?;
    if bytes_eq(ed_kid, pq_kid) {
        return Err(refuse("hybrid legs must have distinct kids"));
    }
    let ed_pub = cur.take(ED_PUB).ok_or_else(bad)?;
    let pq_pub = cur.take(PQ_PUB).ok_or_else(bad)?;
    let body_len = cur.pos;
    let ed_sig = cur.take(ED_SIG).ok_or_else(bad)?;
    let pq_sig = cur.take(PQ_SIG).ok_or_else(bad)?;
    if cur.pos != bytes.len() {
        return Err(refuse("trailing bytes after manifest frame"));
    }
    Ok(Frame {
        epoch,
        generation,
        prev_checkpoint,
        next_epoch_key,
        file_count,
        files_offset,
        ed_kid,
        pq_kid,
        ed_pub,
        pq_pub,
        ed_sig,
        pq_sig,
        body: &bytes[..body_len],
    })
}

/// Signer-side body encoder (allocating; not on any verify path).
/// `files` must already be strictly ascending by path; the
/// encoder refuses otherwise instead of silently sorting, so a
/// signer bug cannot produce a frame the parser would refuse.
#[allow(clippy::too_many_arguments)]
pub fn encode_body(
    epoch: u64,
    generation: u64,
    prev_checkpoint: &[u8; 32],
    next_epoch_key: &[u8; 32],
    files: &[(&[u8], &[u8; 32])],
    ed_kid: &[u8],
    pq_kid: &[u8],
    ed_pub: &[u8; ED25519_PUB_LEN],
    pq_pub: &[u8; MLDSA65_PUB_LEN],
) -> Result<Vec<u8>, Refused> {
    if epoch < 1 || generation < 1 || files.is_empty() || files.len() > MAX_FILES {
        return Err(refuse("cannot encode out-of-shape manifest"));
    }
    check_kid(ed_kid)?;
    check_kid(pq_kid)?;
    if bytes_eq(ed_kid, pq_kid) {
        return Err(refuse("hybrid legs must have distinct kids"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&SCHEMA.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(prev_checkpoint);
    out.extend_from_slice(next_epoch_key);
    out.extend_from_slice(&(files.len() as u32).to_be_bytes());
    let mut prev_path: &[u8] = &[];
    for (path, digest) in files {
        check_path_bytes(path)?;
        if bytes_le(path, prev_path) {
            return Err(refuse("file paths must be strictly ascending"));
        }
        prev_path = path;
        out.extend_from_slice(&(path.len() as u16).to_be_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(*digest);
    }
    out.push(ed_kid.len() as u8);
    out.extend_from_slice(ed_kid);
    out.push(pq_kid.len() as u8);
    out.extend_from_slice(pq_kid);
    out.extend_from_slice(ed_pub);
    out.extend_from_slice(pq_pub);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_bytes() -> Vec<u8> {
        let digest = [0xaa; 32];
        let mut body = encode_body(
            1,
            60,
            &[0xbb; 32],
            &[0xcc; 32],
            &[(b"Caddyfile", &digest), (b"scripts/rout-pull.py", &digest)],
            b"ed-1",
            b"pq-1",
            &[7; ED25519_PUB_LEN],
            &[9; MLDSA65_PUB_LEN],
        )
        .expect("encode");
        body.extend_from_slice(&[3; ED25519_SIG_LEN]);
        body.extend_from_slice(&[5; MLDSA65_SIG_LEN]);
        body
    }

    #[test]
    fn roundtrip_and_exact_eof() {
        let bytes = frame_bytes();
        let frame = parse_frame(&bytes).expect("parse");
        assert_eq!(frame.epoch, 1);
        assert_eq!(frame.generation, 60);
        assert_eq!(frame.file_count, 2);
        assert_eq!(frame.file(0).expect("f0").0, b"Caddyfile");
        assert_eq!(frame.file(1).expect("f1").0, b"scripts/rout-pull.py");
        assert_eq!(frame.file(2), None);
        assert_eq!(
            frame.body.len() + ED25519_SIG_LEN + MLDSA65_SIG_LEN,
            bytes.len()
        );
        // Every truncation and one trailing byte refuse.
        for cut in [0, 8, 103, 104, bytes.len() - 1] {
            assert!(parse_frame(&bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(parse_frame(&trailing).is_err());
        // JSON is not a frame (schema-2 downgrade refuses).
        assert!(parse_frame(br#"{"schema":2}"#).is_err());
    }

    #[test]
    fn header_and_order_mutations_refuse() {
        let bytes = frame_bytes();
        for (offset, value) in [(8, 2u8), (11, 1), (35, 2)] {
            let mut mutated = bytes.clone();
            mutated[offset] = value;
            assert!(parse_frame(&mutated).is_err(), "offset {offset}");
        }
        // Swap the two file entries by rebuilding unsorted: the
        // encoder refuses, and a hand-built unsorted frame (via
        // byte surgery on path_len order) is covered by Kani/fuzz.
        let digest = [0xaa; 32];
        assert!(encode_body(
            1,
            60,
            &[0xbb; 32],
            &[0xcc; 32],
            &[(b"b", &digest), (b"a", &digest)],
            b"ed-1",
            b"pq-1",
            &[7; ED25519_PUB_LEN],
            &[9; MLDSA65_PUB_LEN],
        )
        .is_err());
    }
}
