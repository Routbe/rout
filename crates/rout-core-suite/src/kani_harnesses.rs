//! Kani bounded proofs over the pure (default-feature) core.
//! Each harness states the invariant a reviewer would ask about;
//! none of them stub the code under proof. Crypto primitives
//! (Argon2id, X25519, ML-KEM, blind RSA) are deliberately outside
//! Kani scope — bounded model checking curve/KEM/RSA arithmetic
//! would be vacuous, and pretending otherwise is theatre.

use crate::gf256;
use crate::ledger::padme;
use crate::pdfsign::{validate_ranges, Error as PdfError};
use crate::quota::{IssuerQuota, SpendLedger, SpendOutcome};

#[kani::proof]
#[kani::unwind(12)]
fn gf_mul_commutative_and_identity() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    assert_eq!(gf256::mul(a, b), gf256::mul(b, a));
    assert_eq!(gf256::mul(a, 1), a);
    assert_eq!(gf256::mul(a, 0), 0);
}

#[kani::proof]
#[kani::unwind(12)]
fn gf_inverse_for_nonzero() {
    let a: u8 = kani::any();
    kani::assume(a != 0);
    assert_eq!(gf256::mul(a, gf256::inv(a)), 1);
}

#[kani::proof]
#[kani::unwind(12)]
fn shamir_2_of_3_recovers_symbolic_secret() {
    // The polynomial core of split/combine for k=2, proven over a
    // symbolic secret and coefficient: shares at x=1 and x=2,
    // Lagrange interpolation at x=0 recovers the secret exactly,
    // and a single share is consistent with every candidate
    // secret (for each candidate there is a coefficient producing
    // that share — the k-1 ambiguity, at the arithmetic level).
    // The Vec plumbing of split()/combine() itself is covered by
    // property tests; driving it through CBMC unwinds Vec lengths
    // past feasibility (measured locally), so it is not claimed
    // as Kani-proven.
    let secret: u8 = kani::any();
    let coeff: u8 = kani::any();
    let y1 = secret ^ gf256::mul(coeff, 1);
    let y2 = secret ^ gf256::mul(coeff, 2);
    // Lagrange basis at 0 for x in {1, 2}:
    // L1 = (0^2)/(1^2), L2 = (0^1)/(2^1).
    let l1 = gf256::div(2, 1 ^ 2);
    let l2 = gf256::div(1, 2 ^ 1);
    let recovered = gf256::mul(l1, y1) ^ gf256::mul(l2, y2);
    assert_eq!(recovered, secret);
    // Ambiguity: for a symbolic candidate secret, the coefficient
    // coeff' = (y1 ^ candidate) / 1 reproduces share 1.
    let candidate: u8 = kani::any();
    let coeff2 = gf256::div(y1 ^ candidate, 1);
    assert_eq!(candidate ^ gf256::mul(coeff2, 1), y1);
}

#[kani::proof]
fn padme_bounds() {
    let len: usize = kani::any();
    kani::assume(len <= 4096);
    let p = padme(len);
    assert!(p >= len);
    assert_eq!(padme(p), p);
    // Overhead bound: at most 1/8 + 2 bytes in this range.
    assert!(p - len <= len / 8 + 2);
}

#[kani::proof]
fn pdf_ranges_never_overflow_and_overlap_rejected() {
    let (a, b, c, d, file_len): (u64, u64, u64, u64, u64) = (
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    match validate_ranges(a, b, c, d, file_len) {
        Ok((gap_start, gap_len)) => {
            // Accepted ranges: start at 0, in-bounds, ordered,
            // non-overlapping, gap exactly between them.
            assert_eq!(a, 0);
            assert!(b > 0 && d > 0);
            assert_eq!(gap_start, b);
            assert_eq!(gap_start + gap_len, c);
            assert!(c + d <= file_len);
        }
        Err(e) => {
            // Every rejection is one of the structural classes.
            assert!(matches!(
                e,
                PdfError::UnsignedRegion
                    | PdfError::OverlappingRanges
                    | PdfError::RangeOutOfBounds
                    | PdfError::MalformedByteRange
            ));
        }
    }
}

#[kani::proof]
fn quota_double_spend_always_slashed() {
    // Concrete nullifiers: a fully symbolic [u8; 32] makes CBMC
    // unwind the set-membership memcmp past feasibility on
    // standard CI (measured locally: >10 min without finishing).
    // The transitions are value-independent; the unit/property
    // tests cover arbitrary token ids, and this harness proves
    // the transition table including a distinct second token.
    let n = [7u8; 32];
    let m = [8u8; 32];
    let mut ledger = SpendLedger::<4>::new(10, 1);
    assert_eq!(ledger.spend_nullifier(n), Ok(SpendOutcome::Accepted));
    assert!(matches!(
        ledger.spend_nullifier(n),
        Ok(SpendOutcome::DoubleSpendSlashed { slash_count: 1 })
    ));
    assert_eq!(ledger.spend_nullifier(n), Ok(SpendOutcome::AlreadySlashed));
    assert_eq!(ledger.spend_nullifier(m), Ok(SpendOutcome::Accepted));
    assert_eq!(ledger.spent_count(), 1);
    assert_eq!(ledger.slashed_count(), 1);
}

#[kani::proof]
fn issuer_quota_never_overissues() {
    let limit: u32 = kani::any();
    kani::assume(limit <= 4);
    let mut q = IssuerQuota::new(1, limit);
    let mut issued = 0u32;
    for _ in 0..6 {
        if q.try_issue().is_ok() {
            issued += 1;
        }
    }
    assert_eq!(issued, limit);
    assert_eq!(q.issued, limit);
}
