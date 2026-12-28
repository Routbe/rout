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
//! it borrows the input, validates the whole frame in two passes
//! (structure to exact EOF, then content),
//! and hands out borrowed slices. It never allocates, never
//! recurses, and every length is checked before it is used, so a
//! hostile frame can only refuse. `encode_body` is the signer-side
//! counterpart (allocating, never called on the verify path).
//!
//! Wave4 rewrite (2026-12-28): the cursor is a bare remaining
//! slice advanced only by `split_at_checked` /
//! `split_first_chunk` / `split_first`, and every byte loop
//! (path, kid, equality, ordering) consumes its input
//! sequentially through a slice iterator. There is no position
//! arithmetic and no slice indexing anywhere in the parser, so
//! there is no symbolic-offset access for CBMC to blow up on
//! and no index that could go out of bounds: a short input is
//! `None` from the split, never a panic.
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
    /// Remaining bytes at the file table (extends past it into
    /// kids/keys/signatures; readers stop after `file_count`
    /// entries, which parse-time validation bounded).
    files_rest: &'a [u8],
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
    /// Borrowed `(path, digest)` for file `index`, re-walking
    /// the fixed layout sequentially. The frame was validated
    /// at parse time, so this cannot fail for
    /// `index < file_count`.
    pub fn file(&self, index: u32) -> Option<(&'a [u8], &'a [u8; 32])> {
        if index >= self.file_count {
            return None;
        }
        let mut files = self.files();
        let mut out = None;
        for _ in 0..=index {
            out = files.next()?;
        }
        out
    }

    /// Sequential borrowed `(path, digest)` iterator over the
    /// file table: one forward cursor, no re-walk, no index.
    pub fn files(&self) -> Files<'a> {
        Files {
            cur: Cursor {
                rest: self.files_rest,
            },
            remaining: self.file_count,
        }
    }
}

/// Forward-only file-table iterator (see `Frame::files`).
pub struct Files<'a> {
    cur: Cursor<'a>,
    remaining: u32,
}

impl<'a> Iterator for Files<'a> {
    type Item = Option<(&'a [u8], &'a [u8; 32])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let entry = (|| {
            let path_len = self.cur.u16()? as usize;
            let path = self.cur.take(path_len)?;
            let digest = self.cur.array::<32>()?;
            Some((path, digest))
        })();
        Some(entry)
    }
}

/// Zero-copy forward cursor: the only state is the remaining
/// slice. Every step is one checked split; there is no
/// position to overflow and no index to go out of bounds.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(len)?;
        self.rest = tail;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, tail) = self.rest.split_first_chunk::<N>()?;
        self.rest = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        let (head, tail) = self.rest.split_first()?;
        self.rest = tail;
        Some(*head)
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
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err(refuse("unsafe file path"));
    }
    // Sequential state machine over the byte iterator: current
    // component length + whether it is all dots so far. A
    // component refuses when it is empty (leading, trailing or
    // doubled `/`) or exactly `.` / `..`. No indexing.
    let mut component_len = 0usize;
    let mut component_all_dots = true;
    for byte in path {
        match *byte {
            b'/' => {
                if component_len == 0 || (component_all_dots && component_len <= 2) {
                    return Err(refuse("unsafe file path"));
                }
                component_len = 0;
                component_all_dots = true;
            }
            b'\\' => return Err(refuse("unsafe file path")),
            0x21..=0x7e => {
                component_len += 1;
                if *byte != b'.' {
                    component_all_dots = false;
                }
            }
            _ => return Err(refuse("unsafe file path")),
        }
    }
    if component_len == 0 || (component_all_dots && component_len <= 2) {
        return Err(refuse("unsafe file path"));
    }
    Ok(())
}

pub(crate) fn check_kid(kid: &[u8]) -> Result<(), Refused> {
    if kid.is_empty() || kid.len() > MAX_KID_LEN {
        return Err(refuse("kid must be bounded printable ascii"));
    }
    for byte in kid {
        if !(0x21..=0x7e).contains(byte) {
            return Err(refuse("kid must be bounded printable ascii"));
        }
    }
    Ok(())
}

/// Byte equality / ordering as simultaneous sequential
/// `split_first` walks (no memcmp, no slice-Ord adapters, no
/// indexing): the exact code Kani proves whole-frame.
pub(crate) fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut a_rest = a;
    let mut b_rest = b;
    while let (Some((a_byte, a_tail)), Some((b_byte, b_tail))) =
        (a_rest.split_first(), b_rest.split_first())
    {
        if a_byte != b_byte {
            return false;
        }
        a_rest = a_tail;
        b_rest = b_tail;
    }
    true
}

pub(crate) fn bytes_le(a: &[u8], b: &[u8]) -> bool {
    let mut a_rest = a;
    let mut b_rest = b;
    loop {
        match (a_rest.split_first(), b_rest.split_first()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some((a_byte, a_tail)), Some((b_byte, b_tail))) => {
                if a_byte != b_byte {
                    return a_byte < b_byte;
                }
                a_rest = a_tail;
                b_rest = b_tail;
            }
        }
    }
}

/// Parse and validate one whole frame. Zero allocation: every
/// field of the result borrows `bytes`.
pub fn parse_frame(bytes: &[u8]) -> Result<Frame<'_>, Refused> {
    parse_frame_sized::<ED25519_PUB_LEN, MLDSA65_PUB_LEN, ED25519_SIG_LEN, MLDSA65_SIG_LEN>(bytes)
}

/// The parser, generic over key/signature sizes so Kani can prove
/// the whole frame end to end at scaled sizes and at production
/// sizes with a symbolic control region (see `kani_harnesses`
/// module docs for the measured CBMC profile and the exact
/// bounds proven). The code path is identical, only the four
/// size constants differ.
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
    let mut cur = Cursor { rest: bytes };
    if cur.array::<8>().ok_or_else(bad)? != MAGIC {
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
    let files_rest = cur.rest;
    // Pass 1, structure only: walk every length field to
    // exact EOF before any per-byte content check runs.
    // Oversize path/kid lengths refuse here, before the
    // bytes are taken. This ordering is a security and a
    // proof property: content loops in pass 2 only ever
    // run on a layout already proven to fit the frame
    // exactly, so their length is bounded by the frame's
    // slack over the minimum frame, never by a hostile
    // length field alone.
    for _ in 0..file_count {
        let path_len = cur.u16().ok_or_else(bad)? as usize;
        if path_len > MAX_PATH_LEN {
            return Err(refuse("unsafe file path"));
        }
        cur.take(path_len).ok_or_else(bad)?;
        cur.array::<32>().ok_or_else(bad)?;
    }
    let ed_kid_len = cur.u8().ok_or_else(bad)? as usize;
    if ed_kid_len > MAX_KID_LEN {
        return Err(refuse("kid must be bounded printable ascii"));
    }
    let ed_kid = cur.take(ed_kid_len).ok_or_else(bad)?;
    let pq_kid_len = cur.u8().ok_or_else(bad)? as usize;
    if pq_kid_len > MAX_KID_LEN {
        return Err(refuse("kid must be bounded printable ascii"));
    }
    let pq_kid = cur.take(pq_kid_len).ok_or_else(bad)?;
    let ed_pub = cur.take(ED_PUB).ok_or_else(bad)?;
    let pq_pub = cur.take(PQ_PUB).ok_or_else(bad)?;
    // Signed body = consumed prefix; `cur.rest` is a suffix of
    // `bytes`, so the subtraction cannot underflow, and the
    // split is checked regardless.
    let body_len = bytes.len() - cur.rest.len();
    let (body, _) = bytes.split_at_checked(body_len).ok_or_else(bad)?;
    let ed_sig = cur.take(ED_SIG).ok_or_else(bad)?;
    let pq_sig = cur.take(PQ_SIG).ok_or_else(bad)?;
    if !cur.rest.is_empty() {
        return Err(refuse("trailing bytes after manifest frame"));
    }
    // Pass 2, content: canonical paths in strictly ascending
    // order (duplicates and reordering refuse, so one frame
    // has exactly one encoding of its file set), bounded
    // printable kids, distinct hybrid kids. Re-walking the
    // file table cannot fail after pass 1; every step stays
    // checked and fail-closed regardless.
    let mut files = Cursor { rest: files_rest };
    let mut prev_path: &[u8] = &[];
    for _ in 0..file_count {
        let path_len = files.u16().ok_or_else(bad)? as usize;
        let path = files.take(path_len).ok_or_else(bad)?;
        check_path_bytes(path)?;
        if bytes_le(path, prev_path) {
            return Err(refuse("file paths must be strictly ascending"));
        }
        prev_path = path;
        files.array::<32>().ok_or_else(bad)?;
    }
    check_kid(ed_kid)?;
    check_kid(pq_kid)?;
    if bytes_eq(ed_kid, pq_kid) {
        return Err(refuse("hybrid legs must have distinct kids"));
    }
    Ok(Frame {
        epoch,
        generation,
        prev_checkpoint,
        next_epoch_key,
        file_count,
        files_rest,
        ed_kid,
        pq_kid,
        ed_pub,
        pq_pub,
        ed_sig,
        pq_sig,
        body,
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

    #[test]
    fn path_state_machine_canonicality() {
        for ok in [
            &b"a"[..],
            b".../x",
            b".a/b",
            b"a/.b",
            b"a..b/c",
            b"a/b-c_d.txt",
        ] {
            assert!(check_path_bytes(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            &b""[..],
            b".",
            b"..",
            b"/a",
            b"a/",
            b"a//b",
            b"a/./b",
            b"a/../b",
            b"./a",
            b"../a",
            b"a/.",
            b"a/..",
            b"a\\b",
            b"a b",
            b"a\x7fb",
        ] {
            assert!(check_path_bytes(bad).is_err(), "{bad:?}");
        }
        assert!(check_path_bytes(&[b'a'; MAX_PATH_LEN]).is_ok());
        assert!(check_path_bytes(&[b'a'; MAX_PATH_LEN + 1]).is_err());
    }

    #[test]
    fn hand_built_noncanonical_frames_refuse() {
        // Build frames the encoder would refuse, byte by byte.
        fn build(files: &[(&[u8], [u8; 32])], ed_kid: &[u8], pq_kid: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(MAGIC);
            out.extend_from_slice(&SCHEMA.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&1u64.to_be_bytes());
            out.extend_from_slice(&60u64.to_be_bytes());
            out.extend_from_slice(&1u64.to_be_bytes());
            out.extend_from_slice(&[0xbb; 32]);
            out.extend_from_slice(&[0xcc; 32]);
            out.extend_from_slice(&(files.len() as u32).to_be_bytes());
            for (path, digest) in files {
                out.extend_from_slice(&(path.len() as u16).to_be_bytes());
                out.extend_from_slice(path);
                out.extend_from_slice(digest);
            }
            out.push(ed_kid.len() as u8);
            out.extend_from_slice(ed_kid);
            out.push(pq_kid.len() as u8);
            out.extend_from_slice(pq_kid);
            out.extend_from_slice(&[7; ED25519_PUB_LEN]);
            out.extend_from_slice(&[9; MLDSA65_PUB_LEN]);
            out.extend_from_slice(&[3; ED25519_SIG_LEN]);
            out.extend_from_slice(&[5; MLDSA65_SIG_LEN]);
            out
        }
        let d = [0xaa; 32];
        assert!(parse_frame(&build(&[(b"a", d)], b"ed", b"pq")).is_ok());
        // Unsorted, duplicate, traversal, absolute, empty path.
        assert!(parse_frame(&build(&[(b"b", d), (b"a", d)], b"ed", b"pq")).is_err());
        assert!(parse_frame(&build(&[(b"a", d), (b"a", d)], b"ed", b"pq")).is_err());
        assert!(parse_frame(&build(&[(b"../a", d)], b"ed", b"pq")).is_err());
        assert!(parse_frame(&build(&[(b"/a", d)], b"ed", b"pq")).is_err());
        assert!(parse_frame(&build(&[(b"", d)], b"ed", b"pq")).is_err());
        // Same kid, empty kid, non-printable kid.
        assert!(parse_frame(&build(&[(b"a", d)], b"same", b"same")).is_err());
        assert!(parse_frame(&build(&[(b"a", d)], b"", b"pq")).is_err());
        assert!(parse_frame(&build(&[(b"a", d)], b"e d", b"pq")).is_err());
        // Oversize path (513) and kid (129) refuse structurally.
        let long_path = [b'a'; MAX_PATH_LEN + 1];
        assert!(parse_frame(&build(&[(&long_path, d)], b"ed", b"pq")).is_err());
        let long_kid = [b'k'; MAX_KID_LEN + 1];
        assert!(parse_frame(&build(&[(b"a", d)], &long_kid, b"pq")).is_err());
        // Max-size path and kids accept.
        let max_path = [b'a'; MAX_PATH_LEN];
        let max_kid = [b'k'; MAX_KID_LEN];
        let max_kid2 = [b'j'; MAX_KID_LEN];
        assert!(parse_frame(&build(&[(&max_path, d)], &max_kid, &max_kid2)).is_ok());
    }

    #[test]
    fn large_frame_over_16kib_parses_and_duplicate_refuses() {
        // Same deterministic shape as the fuzz corpus seeds
        // seed-valid-large / seed-mutated-large-duplicate:
        // 300 ascending files, 20,771-byte frame (>= 16 KiB).
        // Production-size parser behaviour is proven here +
        // fuzz, not by whole-frame Kani (BLOCKED, see
        // kani_harnesses module docs).
        let digest = [0xaa; 32];
        let paths: Vec<Vec<u8>> = (0..300)
            .map(|i| format!("dir/file-{i:04}.dat").into_bytes())
            .collect();
        let files: Vec<(&[u8], &[u8; 32])> = paths
            .iter()
            .map(|path| (path.as_slice(), &digest))
            .collect();
        let mut frame = encode_body(
            1,
            60,
            &[0xbb; 32],
            &[0xcc; 32],
            &files,
            b"ed-1",
            b"pq-1",
            &[7; ED25519_PUB_LEN],
            &[9; MLDSA65_PUB_LEN],
        )
        .expect("encode large");
        frame.extend_from_slice(&[3; ED25519_SIG_LEN]);
        frame.extend_from_slice(&[5; MLDSA65_SIG_LEN]);
        assert_eq!(frame.len(), 20_771);
        let parsed = parse_frame(&frame).expect("large frame parses");
        assert_eq!(parsed.file_count, 300);
        assert_eq!(parsed.file(299).expect("last").0, b"dir/file-0299.dat");
        // Mutated twin: last path duplicated (same length),
        // refuses in pass 2 after walking the whole table.
        let mut mutated = frame.clone();
        let last_entry = 104 + 299 * (2 + 17 + 32);
        mutated[last_entry + 2..last_entry + 2 + 17].copy_from_slice(b"dir/file-0298.dat");
        assert!(parse_frame(&mutated).is_err());
    }
}
