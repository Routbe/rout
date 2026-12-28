//! Kani bounded model-checking harnesses (wave4 Block2,
//! 2026-12-28: sequential-cursor parser + real
//! `verify_manifest` body).
//!
//! Previous state (measured 2026-12-28, Kani 0.68.0 /
//! CBMC 6.11.0): compositional proof at scaled sizes
//! (frame <= 160 symbolic bytes, helper stubs), because
//! the old parser's symbolic-offset indexing
//! (`get(pos..end)`, `path[i]`) plus symbolic-length loops
//! made CBMC time out / OOM at production size (5500
//! symbolic bytes: 240 s timeout; stubbed: OOM at 94 s;
//! `check_path_bytes` over 512 symbolic bytes: 180 s
//! timeout at iteration 89). The parser has zero crypto
//! calls, so abstracting Ed25519/ML-DSA never was the fix.
//!
//! Wave4 changes what is proven, without weakening any
//! requirement:
//! 1. Parser rewritten as a bare remaining-slice cursor
//!    advanced only by `split_at_checked` /
//!    `split_first_chunk` / `split_first`; every byte loop
//!    consumes sequentially. No position arithmetic, no
//!    slice indexing in the parser.
//! 2. `verify_manifest` body extracted as
//!    `verify_manifest_sized`, generic over key/signature
//!    sizes and over the two SHA-256 functions and two
//!    signature legs. Production passes the real
//!    functions; harnesses pass recording closures that
//!    return nondeterministic results (legs are FIPS 204
//!    ACVP / Wycheproof KAT-tested, SHA-256 is pinned
//!    `sha2`; neither is re-proven here). Everything else
//!    in the body is the exact production code: parser,
//!    shape gate, constant-time pin comparison, hybrid
//!    AND composition (asserted via call recording),
//!    sequential file-table walk, UTF-8 gate, BTreeMap
//!    and hex construction.
//! 3. Harnesses: helper lemmas (exact, bounded), fully
//!    symbolic scaled frame + verify body with REAL
//!    helpers (no stubs), and production-size frame
//!    (32/1952/64/3309) whose control region (header,
//!    file table, kids, Ed25519 key) is symbolic and
//!    whose opaque tail (ML-DSA key + both signatures,
//!    bytes the parser/body never branch on except via
//!    the abstracted hash/legs) is concrete filler.
//!    Exact bounds and timings are stated per harness
//!    below and in the PR body; anything not listed is
//!    NOT claimed (unit + fuzz cover it).

use super::*;
use std::cell::Cell;

/// Hex digit decoder over the full byte range: accepts
/// exactly `0-9a-f` (lowercase only -- uppercase pins refuse)
/// with the exact nibble value.
#[kani::proof]
fn hex_val_exact_alphabet() {
    let c: u8 = kani::any();
    match hex_val(c) {
        Some(v) => {
            assert!(v < 16);
            assert!(c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            if c.is_ascii_digit() {
                assert_eq!(v, c - b'0');
            } else {
                assert_eq!(v, c - b'a' + 10);
            }
        }
        None => {
            assert!(!c.is_ascii_digit());
            assert!(!(b'a'..=b'f').contains(&c));
        }
    }
}

/// Structural shape gate over the full input range.
#[kani::proof]
fn manifest_shape_gate_exact() {
    let schema: u64 = kani::any();
    let epoch: u64 = kani::any();
    let generation: u64 = kani::any();
    let files_len: usize = kani::any();
    if manifest_shape_ok(schema, epoch, generation, files_len) {
        assert_eq!(schema, SCHEMA);
        assert!(epoch >= 1 && generation >= 1);
        assert!((1..=frame::MAX_FILES).contains(&files_len));
    }
    assert!(!manifest_shape_ok(2, epoch, generation, files_len));
    assert!(!manifest_shape_ok(SCHEMA, 0, generation, files_len));
    assert!(!manifest_shape_ok(SCHEMA, epoch, 0, files_len));
    assert!(!manifest_shape_ok(SCHEMA, epoch, generation, 0));
}

/// Monotone epoch gate over the full u64 range (no bound).
#[kani::proof]
fn epoch_advance_never_rolls_back_or_wraps() {
    let prev: u64 = kani::any();
    let next: u64 = kani::any();
    if epoch_advance_ok(prev, next) {
        assert!(next > prev);
        assert_eq!(next - prev, 1);
    }
    assert!(!epoch_advance_ok(u64::MAX, 0));
    assert!(!epoch_advance_ok(prev, prev));
}

/// Grant window over the full i64 range.
#[kani::proof]
fn grant_window_extremes_refuse() {
    let expires_at: i64 = kani::any();
    let now: i64 = kani::any();
    if grant_window_ok(expires_at, now) {
        assert!(expires_at > now);
        assert!(expires_at - now <= MAX_GRANT_TTL_SECONDS);
    }
    assert!(!grant_window_ok(i64::MIN, i64::MAX));
    assert!(!grant_window_ok(i64::MAX, i64::MIN));
    assert!(!grant_window_ok(now, now));
}

/// Whole frame, arbitrary bytes at production sizes: any
/// 128-byte input (below minimum frame size) refuses.
#[kani::proof]
#[kani::unwind(16)]
fn whole_frame_arbitrary_short_refuses() {
    let bytes: [u8; 128] = kani::any();
    assert!(frame::parse_frame(&bytes).is_err());
}

/// Helper lemma (bounded): an accepted path is non-empty,
/// non-absolute, printable ASCII without backslash, and has
/// no empty/dot/dotdot component. Bound: length <= 16
/// (production MAX_PATH_LEN = 512, not machine-proven at
/// full length as a standalone lemma; the whole-frame
/// harnesses exercise the real helper in situ).
#[kani::proof]
#[kani::unwind(24)]
fn check_path_bytes_accepts_only_canonical_bounded() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 16);
    let path = &buf[..len];
    if frame::check_path_bytes(path).is_ok() {
        assert!(!path.is_empty() && path.len() <= frame::MAX_PATH_LEN);
        assert!(path[0] != b'/');
        let mut component_start = 0usize;
        let mut i = 0usize;
        loop {
            if i == path.len() || path[i] == b'/' {
                let component_len = i - component_start;
                assert!(component_len >= 1);
                if component_len == 1 {
                    assert!(path[component_start] != b'.');
                }
                if component_len == 2 {
                    assert!(path[component_start] != b'.' || path[component_start + 1] != b'.');
                }
                if i == path.len() {
                    break;
                }
                component_start = i + 1;
            } else {
                assert!(path[i] != b'\\' && (0x21..=0x7e).contains(&path[i]));
            }
            i += 1;
        }
    }
}

/// Helper lemma (bounded, exact): kid acceptance is exactly
/// non-empty printable ASCII. Bound: length <= 32
/// (production MAX_KID_LEN = 128).
#[kani::proof]
#[kani::unwind(40)]
fn check_kid_exact_bounded() {
    let buf: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 32);
    let kid = &buf[..len];
    let mut printable = !kid.is_empty();
    let mut rest = kid;
    while let Some((byte, tail)) = rest.split_first() {
        rest = tail;
        if !(0x21..=0x7e).contains(byte) {
            printable = false;
        }
    }
    assert_eq!(frame::check_kid(kid).is_ok(), printable);
    if frame::check_kid(kid).is_ok() {
        assert!(kid.len() <= frame::MAX_KID_LEN);
    }
}

/// Helper lemma (bounded, exact): `bytes_eq` is byte
/// equality. Bound: lengths <= 16.
#[kani::proof]
#[kani::unwind(24)]
fn bytes_eq_exact_bounded() {
    let a_buf: [u8; 16] = kani::any();
    let b_buf: [u8; 16] = kani::any();
    let a_len: usize = kani::any();
    let b_len: usize = kani::any();
    kani::assume(a_len <= 16 && b_len <= 16);
    let a = &a_buf[..a_len];
    let b = &b_buf[..b_len];
    let mut equal = a_len == b_len;
    let mut a_rest = a;
    let mut b_rest = b;
    while let (Some((a_byte, a_tail)), Some((b_byte, b_tail))) =
        (a_rest.split_first(), b_rest.split_first())
    {
        if a_byte != b_byte {
            equal = false;
        }
        a_rest = a_tail;
        b_rest = b_tail;
    }
    assert_eq!(frame::bytes_eq(a, b), equal);
    if frame::bytes_eq(a, b) {
        assert_eq!(a.len(), b.len());
    }
}

/// Helper lemma (bounded, exact): `bytes_le` is
/// lexicographic <=, so `!bytes_le(path, prev)` in the
/// parser is exactly strict ascending. Bound: <= 16.
#[kani::proof]
#[kani::unwind(24)]
fn bytes_le_exact_bounded() {
    let a_buf: [u8; 16] = kani::any();
    let b_buf: [u8; 16] = kani::any();
    let a_len: usize = kani::any();
    let b_len: usize = kani::any();
    kani::assume(a_len <= 16 && b_len <= 16);
    let a = &a_buf[..a_len];
    let b = &b_buf[..b_len];
    // Independent lexicographic specification: first
    // differing byte decides, else shorter-or-equal wins.
    let mut spec_le = a_len <= b_len;
    let mut decided = false;
    let mut a_rest = a;
    let mut b_rest = b;
    while let (Some((a_byte, a_tail)), Some((b_byte, b_tail))) =
        (a_rest.split_first(), b_rest.split_first())
    {
        if !decided && a_byte != b_byte {
            spec_le = a_byte < b_byte;
            decided = true;
        }
        a_rest = a_tail;
        b_rest = b_tail;
    }
    assert_eq!(frame::bytes_le(a, b), spec_le);
}

/// Canonicality assertions shared by the whole-frame
/// harnesses: an accepted frame re-reads as schema 3,
/// reserved 0, epoch/generation >= 1, checkpoint_epoch ==
/// epoch, exact EOF. Header offsets are concrete, so the
/// re-reads are concrete-offset accesses, not symbolic.
fn assert_frame_canonical(bytes: &[u8], f: &frame::Frame<'_>, ed_sig: usize, pq_sig: usize) {
    assert_eq!(&bytes[..8], frame::MAGIC);
    assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 3);
    assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), 0);
    assert!(f.epoch >= 1 && f.generation >= 1);
    assert_eq!(
        f.epoch,
        u64::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19]
        ])
    );
    assert_eq!(
        f.generation,
        u64::from_be_bytes([
            bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27]
        ])
    );
    // checkpoint_epoch (28..36) == epoch (12..20), bytewise.
    let mut i = 0usize;
    while i < 8 {
        assert_eq!(bytes[12 + i], bytes[28 + i]);
        i += 1;
    }
    assert!(f.file_count >= 1 && f.file_count as usize <= frame::MAX_FILES);
    assert!(!f.ed_kid.is_empty() && f.ed_kid.len() <= frame::MAX_KID_LEN);
    assert!(!f.pq_kid.is_empty() && f.pq_kid.len() <= frame::MAX_KID_LEN);
    assert!(!frame::bytes_eq(f.ed_kid, f.pq_kid));
    // Exact EOF: body + both signatures == whole input, so
    // no trailing byte and no truncation was accepted.
    assert_eq!(f.body.len() + ed_sig + pq_sig, bytes.len());
}

/// Fully symbolic scaled frame, REAL helpers (no stubs):
/// key/signature sizes 2/3/2/3, symbolic length <= 160.
/// Accept implies full canonicality (above); Kani also
/// proves no panic / no OOB on any input at this bound.
#[kani::proof]
#[kani::unwind(16)]
fn whole_frame_scaled_real_helpers() {
    let buf: [u8; 160] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 160);
    let bytes = &buf[..len];
    let result = frame::parse_frame_sized::<2, 3, 2, 3>(bytes);
    kani::cover!(result.is_ok());
    if let Ok(f) = result {
        assert_frame_canonical(bytes, &f, 2, 3);
        assert_eq!(f.ed_pub.len(), 2);
        assert_eq!(f.pq_pub.len(), 3);
        assert_eq!(f.ed_sig.len(), 2);
        assert_eq!(f.pq_sig.len(), 3);
    }
}

/// Recording closures for the verify-body harnesses: each
/// leg records call count, argument lengths, domain and
/// its own nondeterministic result, so accept can be
/// asserted to imply BOTH legs were called exactly once
/// with the canonical domain/body and both returned Ok
/// (hybrid AND composition), and the pin gate passed.
struct LegRecord {
    calls: Cell<u32>,
    pub_len: Cell<usize>,
    domain_ok: Cell<bool>,
    body_len: Cell<usize>,
    sig_len: Cell<usize>,
    ok: Cell<bool>,
}

impl LegRecord {
    fn new() -> Self {
        LegRecord {
            calls: Cell::new(0),
            pub_len: Cell::new(0),
            domain_ok: Cell::new(false),
            body_len: Cell::new(0),
            sig_len: Cell::new(0),
            ok: Cell::new(false),
        }
    }
    fn record(
        &self,
        pub_key: &[u8],
        domain: &[u8],
        body: &[u8],
        sig: &[u8],
    ) -> Result<(), Refused> {
        self.calls.set(self.calls.get() + 1);
        self.pub_len.set(pub_key.len());
        self.domain_ok.set(domain == DOMAIN);
        self.body_len.set(body.len());
        self.sig_len.set(sig.len());
        let ok: bool = kani::any();
        self.ok.set(ok);
        if ok {
            Ok(())
        } else {
            Err(refuse("leg"))
        }
    }
    fn assert_called_once_ok(&self, pub_len: usize, body_len: usize, sig_len: usize) {
        assert_eq!(self.calls.get(), 1);
        assert_eq!(self.pub_len.get(), pub_len);
        assert!(self.domain_ok.get());
        assert_eq!(self.body_len.get(), body_len);
        assert_eq!(self.sig_len.get(), sig_len);
        assert!(self.ok.get());
    }
}

/// Real `verify_manifest` body at scaled sizes (2/3/2/3),
/// fully symbolic frame <= 160 bytes, real parser/helpers,
/// hash + legs as recording nondeterministic closures.
/// Accept implies: canonical frame (via the body result),
/// epoch_key == pin (pin gate), both legs called exactly
/// once with domain `rout-manifest-v3`, the exact body
/// and exact key/signature lengths, both Ok, and a
/// non-empty file map. No panic / no OOB at this bound.
#[kani::proof]
#[kani::unwind(80)]
fn verify_body_scaled_real() {
    let buf: [u8; 160] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 160);
    let bytes = &buf[..len];
    let pin: [u8; 32] = kani::any();
    let ed = LegRecord::new();
    let pq = LegRecord::new();
    let result = verify_manifest_sized::<2, 3, 2, 3, _, _, _, _>(
        bytes,
        &pin,
        |_ed_pub, _pq_pub| kani::any(),
        |_body| kani::any(),
        |pub_key, domain, body, sig| ed.record(pub_key, domain, body, sig),
        |pub_key, domain, body, sig| pq.record(pub_key, domain, body, sig),
    );
    kani::cover!(result.is_ok());
    if let Ok(v) = result {
        assert!(v.epoch >= 1 && v.generation >= 1);
        assert_eq!(v.epoch_key_sha256, pin);
        assert!(!v.files.is_empty());
        assert_eq!(v.prev_checkpoint_sha256.len(), 64);
        assert_eq!(v.next_epoch_key_sha256.len(), 64);
        ed.assert_called_once_ok(2, len - 2 - 3, 2);
        pq.assert_called_once_ok(3, len - 2 - 3, 3);
    }
}

/// Real `verify_manifest` body at PRODUCTION sizes
/// (Ed25519 32/64, ML-DSA-65 1952/3309): frame length
/// symbolic in [5468, 5532] (minimum frame 5500 + 32
/// slack, truncations below that refuse at the size gate
/// and are covered by `whole_frame_arbitrary_short_refuses`
/// + unit tests). The 207-byte control region (header,
/// file table, kids, Ed25519 key, plus slack) is fully
/// symbolic; the remaining 5325 bytes are concrete `b'a'`
/// filler standing in for the ML-DSA key and both
/// signatures -- opaque bytes the parser and body never
/// branch on except through the abstracted hash/legs.
/// Real parser, real helpers, real body; hash + legs are
/// recording nondeterministic closures. Accept implies
/// pin gate passed, both legs called exactly once with
/// the canonical domain, exact body and production
/// key/signature lengths, both Ok, non-empty file map.
/// No panic / no OOB at this bound. A fully symbolic
/// 5500-byte frame is NOT claimed: CBMC OOMs on the
/// symbolic array itself (measured, module docs).
#[kani::proof]
#[kani::unwind(224)]
fn verify_body_production_size() {
    const PREFIX: usize = 207;
    const TOTAL: usize = 5532;
    let prefix: [u8; PREFIX] = kani::any();
    let mut buf = [b'a'; TOTAL];
    buf[..PREFIX].copy_from_slice(&prefix);
    let len: usize = kani::any();
    kani::assume(len <= TOTAL && len >= TOTAL - 64);
    let bytes = &buf[..len];
    let pin: [u8; 32] = kani::any();
    let ed = LegRecord::new();
    let pq = LegRecord::new();
    let result = verify_manifest_sized::<
        ED25519_PUB_LEN,
        MLDSA65_PUB_LEN,
        ED25519_SIG_LEN,
        MLDSA65_SIG_LEN,
        _,
        _,
        _,
        _,
    >(
        bytes,
        &pin,
        |_ed_pub, _pq_pub| kani::any(),
        |_body| kani::any(),
        |pub_key, domain, body, sig| ed.record(pub_key, domain, body, sig),
        |pub_key, domain, body, sig| pq.record(pub_key, domain, body, sig),
    );
    kani::cover!(result.is_ok());
    if let Ok(v) = result {
        assert!(v.epoch >= 1 && v.generation >= 1);
        assert_eq!(v.epoch_key_sha256, pin);
        assert!(!v.files.is_empty());
        assert_eq!(v.prev_checkpoint_sha256.len(), 64);
        assert_eq!(v.next_epoch_key_sha256.len(), 64);
        let body_len = len - ED25519_SIG_LEN - MLDSA65_SIG_LEN;
        ed.assert_called_once_ok(ED25519_PUB_LEN, body_len, ED25519_SIG_LEN);
        pq.assert_called_once_ok(MLDSA65_PUB_LEN, body_len, MLDSA65_SIG_LEN);
    }
}
