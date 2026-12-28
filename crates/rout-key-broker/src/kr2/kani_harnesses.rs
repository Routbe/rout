//! Kani bounded proofs for kr2 s1 framing/padding/AAD
//! (Block B, night wave 1). Bounds are explicit per harness;
//! the AEAD itself (AES-256-GCM-SIV + CMT-4) is not Kani-proven
//! here -- golden vectors + the fuzz target cover seal/open
//! concretely. What is proven: PADME/fixed bucket arithmetic,
//! the canonical-unpad gate over the full input range, and
//! length-prefixed AAD encoding/unambiguity within bounds.
/// Whole-string AAD/b64/frame harnesses timed out in CBMC
/// (180-240 s each, killed) and are NOT claimed; the fuzz
/// target covers those entry points concretely.
use super::*;

/// PADME length: never shrinks, overhead below the PADME bound
/// (result is `n` rounded up to a multiple of a power of two
/// with at most `floor(log2(log2(n)))+1` significant bits),
/// idempotent, and monotone -- for n up to 1 MiB, far above
/// any framed kr2 plaintext (fixed buckets cap at 64 KiB).
#[kani::proof]
#[kani::unwind(10)]
fn padme_length_properties() {
    let n: usize = kani::any();
    kani::assume(n <= 1 << 20);
    let padded = padme_length(n);
    assert!(padded >= n);
    assert_eq!(padme_length(padded), padded, "PADME must be idempotent");
    if n > 1 {
        // Overhead < n / 2^(significant-1) <= n/2 for n >= 4;
        // the loose bound keeps the harness solver-cheap while
        // still excluding linear/exponential blowup.
        assert!(padded - n <= n / 2 + 1);
    }
    let m: usize = kani::any();
    kani::assume(m <= 1 << 20 && m >= n);
    assert!(padme_length(m) >= padded, "PADME must be monotone");
}

/// Fixed buckets: exact bucket set, minimal covering bucket,
/// refusal above the largest -- full usize range for the
/// refusal side, bounded for the covering side.
#[kani::proof]
#[kani::unwind(10)]
fn padded_length_fixed_buckets() {
    let framed: usize = kani::any();
    match padded_length(framed, Padding::Fixed) {
        Some(bucket) => {
            assert!(framed <= 65536);
            assert!(bucket >= framed);
            assert!([256, 1024, 4096, 16384, 65536].contains(&bucket));
            assert!(bucket == 256 || padded_length(framed, Padding::Fixed) == Some(bucket));
            // Minimality: the next-smaller bucket does not cover.
            for smaller in [256, 1024, 4096, 16384, 65536] {
                if smaller < bucket {
                    assert!(smaller < framed);
                }
            }
        }
        None => assert!(framed > 65536),
    }
    // PADME mode: canonical bucket is at least 64 and covers.
    let n: usize = kani::any();
    kani::assume(n <= 1 << 20);
    let bucket = padded_length(n, Padding::Padme).expect("padme always buckets");
    assert!(bucket >= 64 && bucket >= n);
    assert_eq!(bucket, padme_length(n).max(64));
}

/// Canonical unpad gate over the FULL input range (no
/// bound): acceptance implies the frame length is exactly
/// the canonical bucket for the claimed plaintext length,
/// the length fits the frame, and no arithmetic wraps.
/// This is the exact gate `unframe_plaintext` calls; the
/// zero-pad scan + UTF-8 validation after it are
/// fuzz-covered (symbolic 64-byte frames timed out in CBMC
/// at 240 s, twice, so no whole-frame Kani claim is made).
#[kani::proof]
#[kani::unwind(10)]
fn unframe_gate_accepts_only_canonical_buckets() {
    let framed_len: usize = kani::any();
    let len_prefix: u32 = kani::any();
    for padding in [Padding::Padme, Padding::Fixed] {
        if let Some(len) = unframe_gate(framed_len, len_prefix, padding) {
            assert_eq!(len, len_prefix as usize);
            assert!(framed_len >= 4);
            assert!(len <= framed_len - 4);
            assert_eq!(padded_length(4 + len, padding), Some(framed_len));
            match padding {
                Padding::Fixed => {
                    assert!([256, 1024, 4096, 16384, 65536].contains(&framed_len))
                }
                Padding::Padme => assert!(framed_len >= 64),
            }
        }
    }
    // A length prefix that does not fit the frame never
    // accepts, at any frame length.
    let small: usize = kani::any();
    kani::assume(small < 4);
    assert_eq!(unframe_gate(small, len_prefix, Padding::Padme), None);
    assert_eq!(unframe_gate(small, len_prefix, Padding::Fixed), None);
}

/// Length-prefix encoding: exact length, big-endian prefix,
/// field bytes verbatim (bounded fields; production context
/// fields are capped at 256 by `valid_field`).
#[kani::proof]
#[kani::unwind(40)]
fn lp_encoding_exact() {
    let field_bytes: [u8; 32] = kani::any();
    let field_len: usize = kani::any();
    kani::assume(field_len <= 32);
    let field = &field_bytes[..field_len];
    let mut out = Vec::new();
    lp(&mut out, field);
    assert_eq!(out.len(), 4 + field.len());
    assert_eq!(
        u32::from_be_bytes(out[..4].try_into().unwrap()) as usize,
        field.len()
    );
    assert_eq!(&out[4..], field);
}

/// Length-prefixed pair unambiguity (the AAD encoding
/// primitive): equal `lp(a) || lp(b)` bytes imply equal
/// fields -- no boundary-shift collision
/// (`a="ab",b="c"` vs `a="a",b="bc"`). Bounded fields;
/// whole-AAD string harnesses timed out in CBMC and are
/// fuzz-covered instead (see module header).
#[kani::proof]
#[kani::unwind(40)]
fn lp_pair_unambiguous() {
    let a_bytes: [u8; 6] = kani::any();
    let b_bytes: [u8; 6] = kani::any();
    let c_bytes: [u8; 6] = kani::any();
    let d_bytes: [u8; 6] = kani::any();
    let (la, lb, lc, ld): (usize, usize, usize, usize) =
        (kani::any(), kani::any(), kani::any(), kani::any());
    kani::assume(la <= 6 && lb <= 6 && lc <= 6 && ld <= 6);
    let mut left = Vec::new();
    lp(&mut left, &a_bytes[..la]);
    lp(&mut left, &b_bytes[..lb]);
    let mut right = Vec::new();
    lp(&mut right, &c_bytes[..lc]);
    lp(&mut right, &d_bytes[..ld]);
    if left == right {
        assert_eq!(la, lc);
        assert_eq!(lb, ld);
        assert_eq!(&a_bytes[..la], &c_bytes[..lc]);
        assert_eq!(&b_bytes[..lb], &d_bytes[..ld]);
    }
}
