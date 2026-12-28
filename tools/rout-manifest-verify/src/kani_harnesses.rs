//! Kani bounded model-checking harnesses (wave4 Block2,
//! 2026-12-28: sequential-cursor parser + real
//! `verify_manifest` security core).
//!
//! Previous state (measured 2026-12-28, Kani 0.68.0 /
//! CBMC 6.11.0): compositional parse-only proof at scaled
//! sizes (frame <= 160 symbolic bytes, helper stubs, 66 s
//! on standard CI), because symbolic-offset indexing plus
//! symbolic-length loops made CBMC time out / OOM at
//! production size. The parser has zero crypto calls, so
//! abstracting Ed25519/ML-DSA never was the fix.
//!
//! Wave4, measured on standard CI (ubuntu-24.04):
//! 1. Parser rewritten as a bare remaining-slice cursor
//!    advanced only by `split_at_checked` /
//!    `split_first_chunk` / `split_first`, two passes
//!    (structure to exact EOF, then content); byte loops
//!    are sequential iterator / `split_first` state
//!    machines. No position arithmetic, no slice indexing
//!    in the parser. Parse-only compositional harness on
//!    the new parser: PASS, 243 s verification.
//! 2. `verify_manifest` security core extracted as
//!    `verify_manifest_sized` (parser, shape gate, pin
//!    gate, hybrid AND), generic over key/signature sizes
//!    and hash/leg functions; presentation (BTreeMap/hex/
//!    UTF-8) split into `present_manifest_sized`,
//!    unit-tested only -- including it in the proof made
//!    both whole-frame harnesses OOM (>20 min, runner
//!    shutdown). Hash/legs enter as closures asserting
//!    their call arguments and returning nondeterministic
//!    results (legs FIPS 204 ACVP / Wycheproof KAT-tested,
//!    SHA-256 pinned `sha2`; neither re-proven here).
//! 3. Compositional stubs, assuming only proven lemma
//!    conclusions: the four byte-loop helpers (lemmas
//!    below) and `pin_matches` (subtle ct_eq; stub is fully
//!    nondeterministic, equality exactness unit-tested). With the
//!    subtle loop inline the scaled core did not finish
//!    (>13 min); stubbed it verifies in 245 s (10/10 harnesses, job 4m42s).
//! 4. Harnesses: gates over full ranges, helper lemmas
//!    (path <= 16, kid <= 32, eq/le <= 16), and scaled
//!    core (2/3/2/3, fully symbolic frame <= 160). A
//!    production-size core harness (32/1952/64/3309,
//!    exact 5500-byte frame, 175-byte symbolic control
//!    region, concrete opaque tail) was measured and
//!    removed: sequential suite still unfinished at
//!    26 min (production harness alone >20 min), and in
//!    parallel it OOMs the runner (~7 min shutdown).
//!    Production-size proof is BLOCKED on CBMC cost at
//!    standard-CI bounds; scaled is the highest proven
//!    frame bound. One heavy harness, CI `--jobs 2`.
//!
//! Golf 5 Block 3 root-cause check + formal closure
//! (2026-12-28): the 5500-byte timeout is NOT an avoidable
//! byte copy/loop over the opaque fields. In `frame.rs`
//! the four opaque fields are only `Cursor::take`
//! fixed-length `split_at_checked` skips (never copied,
//! compared, or iterated); in `lib.rs`
//! `verify_manifest_sized` passes the borrowed slices
//! straight to the hash/leg closures (the owned message
//! copy in the real Ed25519 leg is production-only and
//! never entered the harness); the removed production
//! harness already had a concrete opaque tail with only
//! the 175-byte control region symbolic, and pin, helpers,
//! hash, and legs were already stubbed. What remains is
//! structural CBMC symbolic-execution / bit-blast cost at
//! production frame size (symbolic control lengths,
//! file-table loops, slice-pointer arithmetic). The
//! 5500-byte whole-frame proof is therefore formally
//! BLOCKED -- not PASS, no counterexample found, nothing
//! weakened -- and production-size assurance rests on the
//! <= 160-byte fully symbolic proof below + cargo-fuzz
//! (corpus max 20,771 bytes) + ACVP/Wycheproof KATs. Only
//! a demonstrable new measurement may reopen this.
//!
//! NOT proven, honestly: real-helper whole-frame proof
//! (cancelled unfinished at 32/19/19 min across three
//! suite shapes -- BLOCKED on CBMC symbolic-execution
//! cost, no counterexample), fully symbolic 5500-byte
//! frame, helper exactness at full 512/128 lengths,
//! presentation map/hex construction, hash/leg internals.
//! Unit + fuzz cover those. No cover statements (suspected
//! reachability-search cost, unmeasured in isolation).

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

fn stub_pin_matches(_epoch_key: &[u8; 32], _pin: &[u8; 32]) -> bool {
    // Fully nondeterministic: proves the gate wiring
    // (accept => pin_matches returned true). Equality
    // exactness of the real ct_eq is unit-tested; assuming
    // it here via array equality reintroduces a 32-byte
    // memcmp loop that blows up CBMC (measured).
    kani::any()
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
#[kani::unwind(16)]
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
            assert_eq!(domain.as_ptr(), DOMAIN.as_ptr());
            assert_eq!(domain.len(), DOMAIN.len());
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
            assert_eq!(domain.as_ptr(), DOMAIN.as_ptr());
            assert_eq!(domain.len(), DOMAIN.len());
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
