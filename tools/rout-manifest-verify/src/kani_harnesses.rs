//! Kani bounded model-checking harnesses (wave2 Task B).
//!
//! Whole-frame Kani, honestly: a complete-frame harness
//! (symbolic epoch/generation, exact hashes) timed out in CBMC
//! at 150-280 s on the build machine even at scaled-down
//! key/signature sizes (173-byte frame, concrete hashes, scalar
//! assertions, explicit byte loops, kissat and cadical), so it
//! is NOT shipped and NOT claimed. The parser stays generic over
//! key/signature sizes (`parse_frame_sized`) so the harness can
//! be re-added when CBMC handles it. What is proven below: the
//! pure gates over full ranges and arbitrary-short-input refusal
//! over the whole symbolic input at that length. Frame structure
//! is otherwise unit + fuzz covered; signature legs are KATs.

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
