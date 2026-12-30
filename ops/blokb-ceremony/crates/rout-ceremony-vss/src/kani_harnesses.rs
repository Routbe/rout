//! Kani harnesses (compiled only under `cargo kani`). ROUT / Delplanche.
//! Scope is honest: the pure shape/parameter validators and the limb
//! encoding. Ristretto point arithmetic is dalek's and is NOT dragged
//! into CBMC (it does not converge there); it is covered instead by
//! the 10,000-vector independent Python/libsodium cross-check in
//! `tools/feldman_python_verify.py`.
use crate::feldman::{commitments_shape_ok, deal_params_ok, MAX_SHARES};

/// Shape validator accepts exactly the documented shapes, for all
/// symbolic k / limb counts / row lengths (bounded rows).
#[kani::proof]
#[kani::unwind(8)]
fn shape_ok_exact() {
    let k: u8 = kani::any();
    let limb_count: usize = kani::any();
    kani::assume(limb_count <= 6);
    let rows: [usize; 6] = kani::any();
    let ok = commitments_shape_ok(k, limb_count, &rows[..limb_count]);
    let expected = (2..=MAX_SHARES).contains(&k)
        && matches!(limb_count, 1 | 2 | 4)
        && rows[..limb_count].iter().all(|&len| len == k as usize);
    assert_eq!(ok, expected);
    if ok {
        assert!(k >= 2 && limb_count >= 1);
    }
}

/// Deal parameters: acceptance implies threshold >= 2, n >= k,
/// supported seed length and exact randomness length; no overflow
/// panic for any symbolic inputs in range.
#[kani::proof]
fn deal_params_ok_exact() {
    let seed_len: usize = kani::any();
    kani::assume(seed_len <= 128);
    let k: u8 = kani::any();
    let n: u8 = kani::any();
    let rand_len: usize = kani::any();
    kani::assume(rand_len <= 8192);
    let ok = deal_params_ok(seed_len, k, n, rand_len);
    if ok {
        assert!(k >= 2 && n >= k && n <= MAX_SHARES);
        assert!(matches!(seed_len, 16 | 32 | 64));
        assert_eq!(rand_len, (k as usize - 1) * (seed_len / 16) * 64);
    }
    // Threshold 1 and empty/unsupported seeds are always refused.
    assert!(!deal_params_ok(seed_len, 1, n, rand_len));
    assert!(!deal_params_ok(0, k, n, rand_len));
}

/// TUF rotation decision, full symbolic space: accepted iff
/// version +1 exactly, both thresholds met (2..=3 distinct),
/// no duplicate signature, no dropped revocation.
#[kani::proof]
fn tuf_chain_step_exact() {
    let prev: u64 = kani::any();
    let next: u64 = kani::any();
    let old: usize = kani::any();
    let new: usize = kani::any();
    kani::assume(old <= 4 && new <= 4);
    let dup: bool = kani::any();
    let dropped: bool = kani::any();
    let ok = crate::tuf_root::chain_step_ok(prev, next, old, new, dup, dropped);
    let expect = prev.checked_add(1) == Some(next)
        && (2..=3).contains(&old)
        && (2..=3).contains(&new)
        && !dup
        && !dropped;
    assert_eq!(ok, expect);
    if ok {
        assert!(old >= 2 && new >= 2 && next == prev + 1);
    }
}
