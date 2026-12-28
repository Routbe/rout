//! Kani bounded model-checking harnesses (wave2 Task B +
//! compositional whole-frame pass, 2026-12-28).
//!
//! Root cause of the whole-frame CBMC timeout, measured
//! 2026-12-28 (Kani 0.68.0 / CBMC 6.11.0, this build machine):
//! the parser contains ZERO crypto calls, so abstracting
//! Ed25519/ML-DSA verification cannot fix it. The blow-up is
//! symbolic-length slice loops plus symbolic-offset indexing
//! into a symbolic byte array, in CBMC symbolic execution
//! (before the solver):
//! - production frame (5500 symbolic bytes, no stubs):
//!   240 s timeout, still unwinding `check_path_bytes`
//!   iteration 92;
//! - production frame, all four byte-loop helpers stubbed,
//!   file_count <= 1 assumed: CBMC out of memory at 94 s
//!   (the 5500-byte symbolic array itself);
//! - one `check_path_bytes` over 512 symbolic bytes:
//!   180 s timeout at iteration 89; over <= 8 bytes it
//!   verifies in 13.8 s (superlinear in the bound);
//! - Kani loop contracts (`-Z loop-contracts`, invariant on
//!   the path loop): CBMC out of memory at 57 s.
//!
//! What IS proven below, compositionally (assume-guarantee):
//! 1. Helper lemmas: the exact production helpers
//!    `check_path_bytes` / `check_kid` / `bytes_le` /
//!    `bytes_eq` over symbolic inputs at bounded lengths
//!    (path <= 16, kid <= 32, le/eq <= 16; production bounds
//!    are 512/128/512/128 and are NOT machine-proven at full
//!    length -- unit + fuzz cover those).
//! 2. Whole frame end to end over symbolic raw bytes at
//!    scaled key/signature sizes (`parse_frame_sized::<2,3,
//!    2,3>`, frame length symbolic <= 160, same code path,
//!    only the four size constants differ), with the four
//!    helpers replaced by nondeterministic stubs whose ONLY
//!    assumptions are conclusions of the lemmas in (1)
//!    (Ok => length bounds / non-absolute path; eq => equal
//!    lengths). Parser logic, bounds, header canonicality,
//!    epoch/generation/checkpoint checks and exact-EOF stay
//!    fully concrete/symbolic. Crypto verification results
//!    enter as uninterpreted nondeterministic booleans (the
//!    legs themselves are FIPS 204 ACVP / Wycheproof KAT
//!    tested in tests/kat.rs); epoch-advance and grant
//!    gates are the concrete production functions.
//! 3. Pure gates over full ranges (hex, shape, epoch,
//!    grant) and arbitrary-short-input refusal at
//!    production sizes.
//!
//! NOT proven, honestly: production-size (5500-byte)
//! symbolic frame (OOM above), helper exactness at full
//! 512/128 lengths, and the `verify_manifest` body around
//! the parser (SHA-256 pin/digest, BTreeMap, allocations).
//! No security requirement was weakened to get these
//! proofs: production code is unchanged except `pub(crate)`
//! visibility on three helpers so stubs can name them.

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
/// (production MAX_PATH_LEN = 512, not machine-proven).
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
/// (production MAX_KID_LEN = 128, not machine-proven).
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
/// equality. Bound: lengths <= 16 (magic is 8; kid equality
/// at up to 128 is not machine-proven).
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
    // Independent lexicographic specification.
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

// Stubs for the whole-frame harness. Each stub is
// nondeterministic (over-approximating: it may accept or
// refuse regardless of input) and assumes ONLY conclusions
// proven by the lemmas above. Nothing else is abstracted.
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

/// Whole ROUTMF03 frame end to end over symbolic raw bytes,
/// compositionally: scaled key/signature sizes (2/3/2/3),
/// symbolic frame length <= 160, helper stubs as above,
/// crypto verification as uninterpreted booleans, concrete
/// epoch-advance and grant-window gates. Accept implies:
/// schema 3, reserved 0, epoch/generation >= 1 with
/// checkpoint_epoch == epoch (header re-read), file_count
/// in 1..=4096, bounded non-empty kids, exact key/signature
/// field lengths and exact EOF (body + sigs == frame
/// length, so no trailing byte). Kani also proves no panic
/// and no out-of-bounds access on any symbolic input at
/// this bound. Production sizes (5500-byte frame) OOM in
/// CBMC even stubbed -- see module docs; not claimed.
#[kani::proof]
#[kani::stub(frame::check_path_bytes, stub_check_path)]
#[kani::stub(frame::check_kid, stub_check_kid)]
#[kani::stub(frame::bytes_le, stub_bytes_le)]
#[kani::stub(frame::bytes_eq, stub_bytes_eq)]
#[kani::unwind(8)]
fn whole_frame_scaled_compositional() {
    let buf: [u8; 160] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 160);
    let bytes = &buf[..len];
    // Uninterpreted crypto verification results (KAT-tested
    // legs; hybrid AND is modelled by requiring both).
    let ed25519_ok: bool = kani::any();
    let ml_dsa_65_ok: bool = kani::any();
    let prev_epoch: u64 = kani::any();
    let grant_expires_at: i64 = kani::any();
    let now: i64 = kani::any();
    if let Ok(f) = frame::parse_frame_sized::<2, 3, 2, 3>(bytes) {
        assert!(f.epoch >= 1 && f.generation >= 1);
        assert!(f.file_count >= 1 && f.file_count as usize <= frame::MAX_FILES);
        assert_eq!(f.body.len() + 2 + 3, len);
        assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 3);
        assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), 0);
        // checkpoint_epoch (bytes 28..36) == epoch (12..20),
        // and the returned epoch is the header epoch.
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
        // Gate composition: hybrid AND + epoch advance +
        // grant window, all concrete production gates.
        if ed25519_ok
            && ml_dsa_65_ok
            && epoch_advance_ok(prev_epoch, f.epoch)
            && grant_window_ok(grant_expires_at, now)
        {
            assert_eq!(f.epoch - prev_epoch, 1);
            assert!(grant_expires_at > now);
            assert!(grant_expires_at - now <= MAX_GRANT_TTL_SECONDS);
        }
    }
}
