//! Kani bounded proofs over the pure (default-feature) core.
//! Each harness states the invariant a reviewer would ask about;
//! none of them stub the code under proof. Crypto primitives
//! (Argon2id, X25519, ML-KEM, ristretto255 group arithmetic)
//! are deliberately outside Kani scope — bounded model checking
//! curve/KEM arithmetic would be vacuous, and pretending
//! otherwise is theatre. The DER/CMS/PDF parser cores added in
//! the Tier-S deepening are proven at their pure-function seams
//! (length/integer/time/OID rules, Paeth, number grammar,
//! predictor rows, class priority); whole-document parsing is
//! fuzz-covered, not Kani-claimed.

use crate::cms::{encode_der_length, DigestAlg};
use crate::der;
use crate::gf256;
use crate::ledger::padme;
use crate::pdfdiff::{role, Class};
use crate::pdfsign::{validate_ranges, Error as PdfError};
use crate::pdfxref::{apply_predictor, paeth, parse_integer_token};
use crate::quota::{parse_token_message, token_message, IssuerQuota, SpendLedger, SpendOutcome};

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

// ---- Tier-S deepening harnesses (DER / CMS / PDF / quota) ----

#[kani::proof]
fn der_length_short_form_exact() {
    let first: u8 = kani::any();
    kani::assume(first < 0x80);
    assert_eq!(der::decode_length(first, &[]), Ok((first as usize, 1)));
}

#[kani::proof]
fn der_length_indefinite_and_reserved_rejected() {
    assert_eq!(
        der::decode_length(0x80, &[0, 0]),
        Err(der::Error::BadLength)
    );
    assert_eq!(
        der::decode_length(0xff, &[0, 0]),
        Err(der::Error::BadLength)
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn der_length_long_form_is_minimal() {
    // Two-octet long form over symbolic length bytes: accepted
    // iff minimal (first octet nonzero, value >= 0x80, and the
    // value actually needs two octets or the encoding is the
    // canonical one for its range). Symbolic length-of-length
    // exceeds CBMC feasibility locally, so n is fixed here and
    // the other widths are unit/property covered.
    let rest: [u8; 2] = kani::any();
    match der::decode_length(0x82, &rest) {
        Ok((len, hdr)) => {
            assert_eq!(hdr, 3);
            assert!(rest[0] != 0);
            assert_eq!(len, ((rest[0] as usize) << 8) | rest[1] as usize);
            assert!(len >= 0x80);
        }
        Err(_) => {
            assert!(rest[0] == 0 || (((rest[0] as usize) << 8) | rest[1] as usize) < 0x80);
        }
    }
    assert_eq!(der::decode_length(0x81, &[0x80]), Ok((128, 2)));
    assert_eq!(
        der::decode_length(0x81, &[0x7f]),
        Err(der::Error::BadLength)
    );
}

#[kani::proof]
fn der_integer_minimality() {
    let content: [u8; 3] = kani::any();
    let ok = der::check_integer(&content).is_ok();
    let redundant = (content[0] == 0x00 && content[1] & 0x80 == 0)
        || (content[0] == 0xff && content[1] & 0x80 != 0);
    assert_eq!(ok, !redundant);
}

#[kani::proof]
fn der_civil_time_validity() {
    let year: i64 = kani::any();
    kani::assume((1900..=2100).contains(&year));
    let month: u32 = kani::any();
    let day: u32 = kani::any();
    kani::assume(month <= 14 && day <= 33);
    let r = der::civil_to_unix(year, month, day, 0, 0, 0);
    if r.is_ok() {
        assert!((1..=12).contains(&month));
        assert!((1..=31).contains(&day));
        if month == 2 {
            assert!(day <= 29);
            if day == 29 {
                assert!((year % 4 == 0 && year % 100 != 0) || year % 400 == 0);
            }
        }
        if matches!(month, 4 | 6 | 9 | 11) {
            assert!(day <= 30);
        }
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn der_oid_first_byte_arcs() {
    let first: u8 = kani::any();
    let arcs = der::oid_arcs(&[first]).unwrap();
    assert_eq!(arcs.len(), 2);
    assert!(arcs[0] <= 2);
    if arcs[0] < 2 {
        assert!(arcs[1] < 40);
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn cms_der_length_roundtrip() {
    let len: usize = kani::any();
    kani::assume(len <= 1 << 24);
    let mut out = alloc::vec::Vec::new();
    encode_der_length(len, &mut out);
    let (decoded, hdr) = der::decode_length(out[0], &out[1..]).unwrap();
    assert_eq!(decoded, len);
    assert_eq!(hdr, out.len());
}

#[kani::proof]
fn cms_digest_alg_lengths() {
    assert_eq!(DigestAlg::Sha256.output_len(), 32);
    assert_eq!(DigestAlg::Sha384.output_len(), 48);
    assert_eq!(DigestAlg::Sha512.output_len(), 64);
}

#[kani::proof]
fn pdf_paeth_returns_an_input() {
    let (a, b, c): (u8, u8, u8) = (kani::any(), kani::any(), kani::any());
    let p = paeth(a, b, c);
    assert!(p == a || p == b || p == c);
}

#[kani::proof]
#[kani::unwind(8)]
fn pdf_number_grammar() {
    // Four symbolic ASCII digits parse to the exact integer via
    // the integer-token core of parse_number.
    let d: [u8; 4] = kani::any();
    kani::assume(d.iter().all(|c| c.is_ascii_digit()));
    let v = parse_integer_token(&d).unwrap();
    assert_eq!(
        v,
        (d[0] - b'0') as i64 * 1000
            + (d[1] - b'0') as i64 * 100
            + (d[2] - b'0') as i64 * 10
            + (d[3] - b'0') as i64
    );
    assert!(parse_integer_token(b"").is_err());
    assert!(parse_integer_token(b"-").is_err());
    assert!(parse_integer_token(b"12a").is_err());
    assert_eq!(parse_integer_token(b"-42").unwrap(), -42);
}

#[kani::proof]
#[kani::unwind(16)]
fn pdf_predictor_png_sub_row() {
    // One PNG row, filter Sub, 4 columns: reconstruction is the
    // running sum; output length exact.
    let data: [u8; 5] = kani::any();
    kani::assume(data[0] == 1);
    let out = apply_predictor(&data, 15, 4, 1, 8).unwrap();
    assert_eq!(out.len(), 4);
    assert_eq!(out[0], data[1]);
    assert_eq!(out[1], data[2].wrapping_add(out[0]));
    assert_eq!(out[3], data[4].wrapping_add(out[2]));
    // Illegal filter byte rejects.
    let bad: [u8; 5] = [9, 1, 2, 3, 4];
    assert!(apply_predictor(&bad, 15, 4, 1, 8).is_err());
}

#[kani::proof]
fn pdf_ranges_zero_length_rejected() {
    let file_len: u64 = kani::any();
    kani::assume(file_len > 0);
    assert!(validate_ranges(0, 0, 0, file_len, file_len).is_err());
    assert!(validate_ranges(0, file_len, file_len, 0, file_len).is_err());
}

#[kani::proof]
#[kani::unwind(40)]
fn quota_token_message_roundtrip() {
    let epoch: u32 = kani::any();
    let scope: u16 = kani::any();
    let token_id = [0x5au8; 32];
    let msg = token_message(epoch, scope, &token_id);
    assert_eq!(parse_token_message(&msg).unwrap(), (epoch, scope, token_id));
}

#[kani::proof]
#[kani::unwind(12)]
fn gf_mul_by_two_is_xtime() {
    // Symbolic xtime: mul(a, 2) is the AES reduction step.
    // (Full associativity/distributivity over three symbolic
    // operands exceeds CBMC feasibility on standard CI —
    // measured >4 min locally without finishing — so it is
    // property-tested, not Kani-claimed.)
    let a: u8 = kani::any();
    let expect = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
    assert_eq!(gf256::mul(a, 2), expect);
    assert_eq!(gf256::pow(a, 1), a);
    assert_eq!(gf256::pow(a, 0), 1);
}

#[kani::proof]
#[kani::unwind(12)]
fn gf_div_inverts_mul() {
    let (a, b): (u8, u8) = (kani::any(), kani::any());
    kani::assume(b != 0);
    assert_eq!(gf256::div(gf256::mul(a, b), b), a);
}

#[kani::proof]
fn padme_monotonic_bounded() {
    let a: usize = kani::any();
    let b: usize = kani::any();
    kani::assume(a <= b && b <= 8192);
    assert!(padme(a) <= padme(b));
    assert!(padme(a) >= a);
}

#[kani::proof]
fn pdfdiff_class_priority() {
    // Sig dict beats DSS; page content beats annotation;
    // DSS alone is DSS; nothing is Unknown.
    assert_eq!(
        Class::from_roles(role::SIG_DICT | role::DSS),
        Class::SigDict
    );
    assert_eq!(
        Class::from_roles(role::PAGE_CONTENT | role::ANNOTATION),
        Class::PageContent
    );
    assert_eq!(Class::from_roles(role::DSS), Class::Dss);
    assert_eq!(Class::from_roles(0), Class::Unknown);
    let roles: u32 = kani::any();
    if roles & role::SIG_DICT != 0 {
        assert_eq!(Class::from_roles(roles), Class::SigDict);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn der_set_order_pair() {
    // SET { INTEGER a, INTEGER b } encodings: accepted iff
    // lexicographic order, i.e. a <= b for single-byte values.
    // (The whole-content check_set_order path is fuzz/unit
    // covered; Kani proves the ordering core it delegates to.)
    let (a, b): (u8, u8) = (kani::any(), kani::any());
    kani::assume(a < 0x80 && b < 0x80);
    assert_eq!(
        der::set_order_pair_ok(&[0x02, 0x01, a], &[0x02, 0x01, b]),
        a <= b
    );
}
