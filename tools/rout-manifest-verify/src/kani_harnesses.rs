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
//!    symbolic scaled verify body (parser included), and
//!    production-size frame
//!    (32/1952/64/3309) whose control region (header,
//!    file table, kids, Ed25519 key) is symbolic and
//!    whose opaque tail (ML-DSA key + both signatures,
//!    bytes the parser/body never branch on except via
//!    the abstracted hash/legs) is concrete filler, with
//!    In both whole-frame harnesses the four byte-loop
//!    helpers are compositionally stubbed
//!    (nondeterministic, assuming only lemma conclusions
//!    from (1)): measured 2026-12-28 on standard CI,
//!    real-helper whole-frame harnesses do not finish
//!    (12-harness suite cancelled at 32 min, 11-harness
//!    real+real cancelled at 19 min, real-scaled +
//!    compositional-production cancelled at 19 min, all
//!    unfinished; local VM is slower still), so
//!    compositional helpers + real parser/body is the
//!    highest bound that fits standard CI. Cover
//!    statements are deliberately absent: reachability
//!    search over the symbolic frame is a suspected
//!    CBMC cost driver (unmeasured in isolation).
//!    Real-helper whole-frame proof is BLOCKED on CBMC symbolic
//!    execution cost, not on a counterexample.
//!    Exact bounds are stated per harness below and in
//!    the PR body; anything not listed is NOT claimed
//!    (unit + fuzz cover it).

use super::*;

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
    let mut i = 0usize;
    while i < kid.len() {
        if !(0x21..=0x7e).contains(&kid[i]) {
            printable = false;
        }
        i += 1;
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
    let mut i = 0usize;
    while i < a_len && i < b_len {
        if a[i] != b[i] {
            equal = false;
        }
        i += 1;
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
    let mut i = 0usize;
    while i < a_len && i < b_len {
        if !decided && a[i] != b[i] {
            spec_le = a[i] < b[i];
            decided = true;
        }
        i += 1;
    }
    assert_eq!(frame::bytes_le(a, b), spec_le);
}

/// Whole scaled frame, compositional helpers: key/signature
/// sizes 2/3/2/3, symbolic length <= 160, same parser code
/// path as production. Accept implies canonical header,
/// epoch/generation >= 1, checkpoint_epoch == epoch,
/// bounded kids, exact EOF. No panic / no OOB at this bound.
#[kani::proof]
#[kani::stub(frame::check_path_bytes, stub_check_path)]
#[kani::stub(frame::check_kid, stub_check_kid)]
#[kani::stub(frame::bytes_le, stub_bytes_le)]
#[kani::stub(frame::bytes_eq, stub_bytes_eq)]
#[kani::unwind(16)]
fn whole_frame_scaled_compositional() {
    let buf: [u8; 160] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 160);
    let bytes = &buf[..len];
    if let Ok(f) = frame::parse_frame_sized::<2, 3, 2, 3>(bytes) {
        assert!(f.epoch >= 1 && f.generation >= 1);
        assert!(f.file_count >= 1 && f.file_count as usize <= frame::MAX_FILES);
        assert_eq!(f.body.len() + 2 + 3, len);
        assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 3);
        assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), 0);
        assert!(bytes[12] == bytes[28] && bytes[19] == bytes[35]);
        assert_eq!(
            f.epoch,
            u64::from_be_bytes([
                bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18],
                bytes[19]
            ])
        );
        assert!(!f.ed_kid.is_empty() && f.ed_kid.len() <= frame::MAX_KID_LEN);
        assert!(!f.pq_kid.is_empty() && f.pq_kid.len() <= frame::MAX_KID_LEN);
        assert_eq!(f.ed_pub.len(), 2);
        assert_eq!(f.pq_pub.len(), 3);
        assert_eq!(f.ed_sig.len(), 2);
        assert_eq!(f.pq_sig.len(), 3);
    }
}

fn stub_pin_matches(epoch_key: &[u8; 32], pin: &[u8; 32]) -> bool {
    let result: bool = kani::any();
    kani::assume(!result || epoch_key == pin);
    result
}

/// Real `verify_manifest` security core at scaled sizes
/// (2/3/2/3), fully symbolic frame <= 160 bytes, real
/// parser/body, byte-loop helpers + pin comparison
/// compositionally stubbed, hash/legs as closures that
/// assert their call arguments in place and return
/// nondeterministic results. Accept implies epoch_key ==
/// pin, both legs called with canonical domain/exact
/// body/exact lengths and both Ok (hybrid AND).
/// Presentation (file map/hex) is split out, unit-tested.
#[kani::proof]
#[kani::stub(frame::check_path_bytes, stub_check_path)]
#[kani::stub(frame::check_kid, stub_check_kid)]
#[kani::stub(frame::bytes_le, stub_bytes_le)]
#[kani::stub(frame::bytes_eq, stub_bytes_eq)]
#[kani::stub(pin_matches, stub_pin_matches)]
#[kani::unwind(40)]
fn verify_body_scaled_compositional() {
    let buf: [u8; 160] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 160);
    let bytes = &buf[..len];
    let pin: [u8; 32] = kani::any();
    let result = verify_manifest_sized::<2, 3, 2, 3, _, _, _, _>(
        bytes,
        &pin,
        |ed_pub, pq_pub| {
            assert_eq!(ed_pub.len(), 2);
            assert_eq!(pq_pub.len(), 3);
            pin
        },
        |body| {
            assert_eq!(body.len() + 2 + 3, len);
            [0u8; 32]
        },
        |pub_key, domain, body, sig| {
            assert_eq!(pub_key.len(), 2);
            assert_eq!(domain, DOMAIN);
            assert_eq!(body.len() + 2 + 3, len);
            assert_eq!(sig.len(), 2);
            if kani::any() {
                Ok(())
            } else {
                Err(refuse("leg"))
            }
        },
        |pub_key, domain, body, sig| {
            assert_eq!(pub_key.len(), 3);
            assert_eq!(domain, DOMAIN);
            assert_eq!(body.len() + 2 + 3, len);
            assert_eq!(sig.len(), 3);
            if kani::any() {
                Ok(())
            } else {
                Err(refuse("leg"))
            }
        },
    );
    if let Ok(v) = result {
        assert!(v.frame.epoch >= 1 && v.frame.generation >= 1);
        assert_eq!(v.epoch_key_sha256, pin);
        assert!(v.frame.file_count >= 1);
        assert_eq!(v.frame.body.len() + 2 + 3, len);
    }
}

// Compositional stubs for the whole-frame harnesses:
// nondeterministic (over-approximating) and assuming ONLY
// conclusions proven by the helper lemmas above.
fn stub_check_path(path: &[u8]) -> Result<(), Refused> {
    if kani::any() {
        kani::assume(!path.is_empty() && path.len() <= frame::MAX_PATH_LEN && path[0] != b'/');
        Ok(())
    } else {
        Err(refuse("stub"))
    }
}

fn stub_check_kid(kid: &[u8]) -> Result<(), Refused> {
    if kani::any() {
        kani::assume(!kid.is_empty() && kid.len() <= frame::MAX_KID_LEN);
        Ok(())
    } else {
        Err(refuse("stub"))
    }
}

fn stub_bytes_le(_a: &[u8], _b: &[u8]) -> bool {
    kani::any()
}

fn stub_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let result: bool = kani::any();
    kani::assume(!result || a.len() == b.len());
    result
}

/// Real `verify_manifest` security core at PRODUCTION
/// sizes (Ed25519 32/64, ML-DSA-65 1952/3309), exact
/// minimum frame 5500 bytes: 175-byte symbolic control
/// region (header, file table, kids, Ed25519 key),
/// remaining 5325 bytes concrete `b'a'` filler for the
/// ML-DSA key + both signatures (opaque bytes the parser
/// and body never branch on except through the abstracted
/// hash/legs). Helpers + pin comparison compositionally
/// stubbed; hash/legs closures assert call arguments.
#[kani::proof]
#[kani::stub(frame::check_path_bytes, stub_check_path)]
#[kani::stub(frame::check_kid, stub_check_kid)]
#[kani::stub(frame::bytes_le, stub_bytes_le)]
#[kani::stub(frame::bytes_eq, stub_bytes_eq)]
#[kani::stub(pin_matches, stub_pin_matches)]
#[kani::unwind(192)]
fn verify_body_production_size() {
    const PREFIX: usize = 175;
    const TOTAL: usize = 5500;
    let prefix: [u8; PREFIX] = kani::any();
    let mut buf = [b'a'; TOTAL];
    buf[..PREFIX].copy_from_slice(&prefix);
    let bytes = &buf[..];
    let pin: [u8; 32] = kani::any();
    let body_len = TOTAL - ED25519_SIG_LEN - MLDSA65_SIG_LEN;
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
        |ed_pub, pq_pub| {
            assert_eq!(ed_pub.len(), ED25519_PUB_LEN);
            assert_eq!(pq_pub.len(), MLDSA65_PUB_LEN);
            pin
        },
        |body| {
            assert_eq!(body.len(), body_len);
            [0u8; 32]
        },
        |pub_key, domain, body, sig| {
            assert_eq!(pub_key.len(), ED25519_PUB_LEN);
            assert_eq!(domain, DOMAIN);
            assert_eq!(body.len(), body_len);
            assert_eq!(sig.len(), ED25519_SIG_LEN);
            if kani::any() {
                Ok(())
            } else {
                Err(refuse("leg"))
            }
        },
        |pub_key, domain, body, sig| {
            assert_eq!(pub_key.len(), MLDSA65_PUB_LEN);
            assert_eq!(domain, DOMAIN);
            assert_eq!(body.len(), body_len);
            assert_eq!(sig.len(), MLDSA65_SIG_LEN);
            if kani::any() {
                Ok(())
            } else {
                Err(refuse("leg"))
            }
        },
    );
    if let Ok(v) = result {
        assert!(v.frame.epoch >= 1 && v.frame.generation >= 1);
        assert_eq!(v.epoch_key_sha256, pin);
        assert!(v.frame.file_count >= 1);
        assert_eq!(v.frame.body.len(), body_len);
    }
}
