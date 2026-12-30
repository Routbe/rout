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
