//! Kani bounded proofs for the broker binary's monotone
//! epoch gate, bulk-exfil breaker and identity expiry window
//! (Block B, night wave 1). Epoch/expiry gates are proven
//! over the full u64 range; the breaker over bounded limits
//! plus the `u32::MAX` overflow corner explicitly.

use super::*;

/// Epoch advance: strictly forward by 1..=1_000_000, never a
/// rollback, never a wrap. Full u64 range, no bound.
#[kani::proof]
fn epoch_advance_never_rolls_back_or_wraps() {
    let epoch: u64 = kani::any();
    let new: u64 = kani::any();
    if epoch_advance_ok(epoch, new) {
        assert!(new > epoch);
        assert!(new - epoch <= 1_000_000);
    }
    assert!(!epoch_advance_ok(epoch, epoch));
    assert!(!epoch_advance_ok(u64::MAX, 0));
    assert!(!epoch_advance_ok(u64::MAX, u64::MAX));
}

/// Identity expiry window over the full u64 range: a payload
/// expiry near `u64::MAX` refuses instead of overflowing
/// (the pre-harness code computed `expiry + 300` directly).
#[kani::proof]
fn identity_expiry_window_never_overflows() {
    let expiry: u64 = kani::any();
    let now: u64 = kani::any();
    if identity_expiry_ok(expiry, now) {
        assert!(expiry + 300 >= now);
        assert!(expiry <= now + 86_400);
    }
    assert!(!identity_expiry_ok(u64::MAX, now));
    assert!(!identity_expiry_ok(0, u64::MAX));
}

/// Bulk-exfil breaker: within one window at most `limit`
/// charges succeed; once tripped it stays tripped (no
/// auto-reset inside `charge`); count never exceeds
/// `limit + 1`. Bounded limit, symbolic starting state.
/// Window expiry is an explicit input to the pure core;
/// this harness holds it unexpired, the max-limit harness
/// also charges with expiry after tripping.
#[kani::proof]
#[kani::unwind(20)]
fn breaker_never_exceeds_limit() {
    let limit: u32 = kani::any();
    kani::assume(limit <= 8);
    let start_count: u32 = kani::any();
    kani::assume(start_count <= limit);
    let mut breaker = BreakerCore {
        limit,
        count: start_count,
        tripped: kani::any(),
    };
    let mut successes = 0u32;
    for _ in 0..12 {
        let was_tripped = breaker.tripped;
        match breaker.charge(false) {
            Ok(()) => {
                assert!(!was_tripped, "tripped breaker must stay tripped");
                successes += 1;
            }
            Err(code) => assert_eq!(code, STATUS_BREAKER),
        }
        assert!(breaker.count <= limit + 1);
        if breaker.tripped {
            assert!(breaker.charge(false).is_err());
        }
    }
    assert!(successes <= limit);
}

/// The overflow corner: `limit == count == u32::MAX` must
/// trip, not wrap to a fresh counter (pre-harness code used
/// `count += 1`, which panics in debug and wraps in release,
/// silently disabling the breaker at that limit).
#[kani::proof]
#[kani::unwind(10)]
fn breaker_max_limit_trips_instead_of_wrapping() {
    let mut breaker = BreakerCore {
        limit: u32::MAX,
        count: u32::MAX,
        tripped: false,
    };
    assert_eq!(breaker.charge(false), Err(STATUS_BREAKER));
    assert!(breaker.tripped);
    assert_eq!(breaker.charge(true), Err(STATUS_BREAKER));
}
