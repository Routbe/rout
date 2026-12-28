//! Kani bounded model-checking harnesses (Block B, night wave 1).
//!
//! Scope, honestly: these prove absence of panics/overflows and
//! the stated monotonicity/shape invariants for the pure gates
//! of the schema-2 manifest verifier, over the full input
//! range where stated. They do NOT prove the Ed25519/ML-DSA-65
//! legs or serde_json's parser; the cargo-fuzz target
//! (`fuzz/fuzz_targets/fuzz_manifest_parser.rs`) covers the
//! parser entry point with concrete exploration.
//! Whole-string harnesses (hex roundtrip, pin canonicality,
//! path gate, JSON escaping, canonical body, base64) timed
//! out in CBMC at 180-240 s each on this machine and are NOT
//! claimed as Kani-proven; they are fuzz/unit covered. The
//! arithmetic primitives those paths rely on (`hex_val`,
//! shape/epoch/grant gates) are proven below.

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

/// Structural shape gate over the full input range:
/// acceptance implies exact schema 2, positive
/// epoch/generation and a non-empty bounded file set.
#[kani::proof]
fn manifest_shape_gate_exact() {
    let schema: u64 = kani::any();
    let epoch: u64 = kani::any();
    let generation: u64 = kani::any();
    let files_len: usize = kani::any();
    if manifest_shape_ok(schema, epoch, generation, files_len) {
        assert_eq!(schema, SCHEMA);
        assert!(epoch >= 1 && generation >= 1);
        assert!((1..=MAX_FILES).contains(&files_len));
    }
    assert!(!manifest_shape_ok(1, epoch, generation, files_len));
    assert!(!manifest_shape_ok(SCHEMA, 0, generation, files_len));
    assert!(!manifest_shape_ok(SCHEMA, epoch, 0, files_len));
    assert!(!manifest_shape_ok(SCHEMA, epoch, generation, 0));
}

/// Monotone epoch gate over the full u64 range (no bound):
/// acceptance implies exactly +1, hence strictly increasing,
/// and `u64::MAX` can never advance (no wrap to 0).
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

/// Grant window over the full i64 range: acceptance implies a
/// real TTL in 1..=3600 s; extremes refuse, never overflow.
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

/// Manifest size gate: empty and over-cap inputs refuse before
/// the JSON parser runs. (Parser internals are fuzz-covered,
/// not Kani-proven; see the module header.)
#[kani::proof]
#[kani::unwind(10)]
fn parse_manifest_size_gate() {
    assert!(parse_manifest(&[]).is_err());
    let oversized = vec![b'{'; MAX_MANIFEST_BYTES + 1];
    assert!(parse_manifest(&oversized).is_err());
}
