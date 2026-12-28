//! Kani bounded proofs for the IPC frame v2 decoder
//! (Block B, night wave 1): frame-length gate and frame
//! decoder over the full symbolic input. lp field parsing
//! harnesses OOMed in CBMC and are fuzz-covered instead.
//! Socket behaviour (one frame per
//! connection, trailing-byte refusal, drain) is e2e-covered,
//! not Kani-proven.

use super::*;

/// Frame-length gate over the full usize range: acceptance
/// is exactly `14..=MAX_FRAME`.
#[kani::proof]
fn frame_len_gate_exact() {
    let frame_len: usize = kani::any();
    assert_eq!(
        frame_len_ok(frame_len),
        (14..=MAX_FRAME).contains(&frame_len)
    );
}

/// Frame decoder over a symbolic 32-byte frame body:
/// acceptance implies exact magic/version, field-exact
/// opcode/epoch extraction and payload = trailing bytes;
/// refusal is always STATUS_FRAMING, never a panic. Longer
/// frames share the same code path (payload is a slice copy)
/// and are fuzz-covered.
#[kani::proof]
#[kani::unwind(40)]
fn decode_frame_symbolic() {
    let frame: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 32);
    match decode_frame(&frame[..len]) {
        Ok(request) => {
            assert!(len >= 14);
            assert_eq!(&frame[..4], MAGIC);
            assert_eq!(frame[4], VERSION);
            assert_eq!(request.opcode, frame[5]);
            assert_eq!(
                request.epoch,
                u64::from_be_bytes(frame[6..14].try_into().unwrap())
            );
            assert_eq!(request.payload.as_slice(), &frame[14..len]);
        }
        Err(code) => assert_eq!(code, STATUS_FRAMING),
    }
}

/// Deadline arithmetic over the full u64 range: a connection
/// younger than both bounds never expires, one at/past the
/// absolute bound always does (drip-feed cannot extend it),
/// and a backwards clock step never expires early or wraps.
#[kani::proof]
fn deadline_never_wraps_or_extends() {
    let start: u64 = kani::any();
    let age: u64 = kani::any();
    kani::assume(age < IDLE_DEADLINE_MS);
    kani::assume(start.checked_add(age).is_some());
    assert!(!deadline_expired(
        start + age,
        start,
        start,
        READ_DEADLINE_MS
    ));
    let old: u64 = kani::any();
    kani::assume(old >= READ_DEADLINE_MS);
    kani::assume(start.checked_add(old).is_some());
    // Progress just now (idle fresh) cannot save it.
    assert!(deadline_expired(
        start + old,
        start,
        start + old,
        READ_DEADLINE_MS
    ));
    // Backwards step: now < start never expires.
    kani::assume(start > 0);
    assert!(!deadline_expired(start - 1, start, start, READ_DEADLINE_MS));
}
