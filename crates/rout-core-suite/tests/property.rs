//! Property tests over the pure core. Deterministic seeds via
//! proptest's default RNG persistence off in CI; failures shrink
//! to minimal counterexamples.

use proptest::prelude::*;
use rout_core_suite::cms::encode_der_length;
use rout_core_suite::der;
use rout_core_suite::encoding::{decode_share, encode_share};
use rout_core_suite::gf256;
use rout_core_suite::ledger::{pad, padme, unpad};
use rout_core_suite::pdfsign::validate_ranges;
use rout_core_suite::pdfxref::{apply_predictor, paeth, parse_number, Object};
use rout_core_suite::shamir::{combine, split};

proptest! {
    #[test]
    fn gf_field_laws(a in any::<u8>(), b in any::<u8>(), c in any::<u8>()) {
        prop_assert_eq!(gf256::mul(a, b), gf256::mul(b, a));
        prop_assert_eq!(
            gf256::mul(a, b ^ c),
            gf256::mul(a, b) ^ gf256::mul(a, c)
        );
        if a != 0 {
            prop_assert_eq!(gf256::mul(a, gf256::inv(a)), 1);
            prop_assert_eq!(gf256::div(gf256::mul(a, b), a), b);
        }
    }

    #[test]
    fn shamir_any_k_of_n_recovers(
        secret in prop::collection::vec(any::<u8>(), 1..=64),
        k in 1u8..=6,
        extra in 0u8..=6,
        seed in any::<u64>(),
    ) {
        let n = k + extra;
        let rand_len = (k as usize - 1) * secret.len();
        let mut s = seed | 1;
        let rand: Vec<u8> = (0..rand_len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 32) as u8
            })
            .collect();
        let shares = split(&secret, k, n, &rand).unwrap();
        // Every contiguous k-window and the full set recover.
        for start in 0..=(n - k) as usize {
            prop_assert_eq!(
                combine(&shares[start..start + k as usize], k).unwrap(),
                secret.clone()
            );
        }
        prop_assert_eq!(combine(&shares, k).unwrap(), secret.clone());
        if k > 1 {
            prop_assert!(combine(&shares[..k as usize - 1], k).is_err());
        }
        // Human encoding roundtrips every share.
        for share in &shares {
            let text = encode_share(share, k, n).unwrap();
            let decoded = decode_share(&text).unwrap();
            prop_assert_eq!(&decoded.share, share);
            prop_assert_eq!((decoded.k, decoded.n), (k, n));
        }
    }

    #[test]
    fn padme_bucket_roundtrip(len in 0usize..=4096) {
        let data = vec![0x5au8; len];
        let (bucket, padded) = pad(&data).unwrap();
        prop_assert_eq!(bucket as usize, padme(4 + len));
        prop_assert_eq!(padded.len(), bucket as usize);
        prop_assert_eq!(unpad(&padded, bucket).unwrap(), data);
    }

    #[test]
    fn pdf_ranges_accepted_implies_structural_invariants(
        a in any::<u64>(), b in any::<u64>(), c in any::<u64>(),
        d in any::<u64>(), file_len in any::<u64>(),
    ) {
        if let Ok((gap_start, gap_len)) = validate_ranges(a, b, c, d, file_len) {
            prop_assert_eq!(a, 0);
            prop_assert_eq!(gap_start, b);
            prop_assert_eq!(gap_start + gap_len, c);
            prop_assert!(c + d <= file_len);
        }
    }
}

proptest! {
    #[test]
    fn der_length_encode_decode_roundtrip(len in 0usize..=(1 << 24)) {
        let mut out = Vec::new();
        encode_der_length(len, &mut out);
        let (decoded, hdr) = der::decode_length(out[0], &out[1..]).unwrap();
        prop_assert_eq!(decoded, len);
        prop_assert_eq!(hdr, out.len());
        // Minimal: short form iff len < 128.
        prop_assert_eq!(out.len() == 1, len < 128);
    }

    #[test]
    fn der_integer_minimality_matches_rule(content in prop::collection::vec(any::<u8>(), 1..=8)) {
        let redundant = content.len() > 1
            && ((content[0] == 0x00 && content[1] & 0x80 == 0)
                || (content[0] == 0xff && content[1] & 0x80 != 0));
        prop_assert_eq!(der::check_integer(&content).is_ok(), !redundant);
    }

    #[test]
    fn civil_time_roundtrip_bounds(
        year in 1900i64..=2100,
        month in 1u32..=12,
        day in 1u32..=28,
        hour in 0u32..=23,
        min in 0u32..=59,
        sec in 0u32..=59,
    ) {
        let t = der::civil_to_unix(year, month, day, hour, min, sec).unwrap();
        // One day later is exactly +86400 (day <= 28 always
        // exists in the next day within the same month or the
        // civil algorithm handles the boundary via a fresh
        // call only when day < 28).
        if day < 28 {
            let t2 = der::civil_to_unix(year, month, day + 1, hour, min, sec).unwrap();
            prop_assert_eq!(t2 - t, 86_400);
        }
    }

    #[test]
    fn pdf_number_int_roundtrip(v in -1_000_000_000i64..=1_000_000_000) {
        let text = v.to_string();
        prop_assert_eq!(parse_number(text.as_bytes()).unwrap(), Object::Int(v));
    }

    #[test]
    fn png_predictor_sub_roundtrip(row in prop::collection::vec(any::<u8>(), 1..=64)) {
        // Encode one Sub-filtered row, decode must invert it.
        let mut encoded = vec![1u8];
        let mut prev = 0u8;
        for &b in &row {
            encoded.push(b.wrapping_sub(prev));
            prev = b;
        }
        let decoded = apply_predictor(&encoded, 15, row.len(), 1, 8).unwrap();
        prop_assert_eq!(decoded, row);
    }

    #[test]
    fn paeth_always_an_input(a in any::<u8>(), b in any::<u8>(), c in any::<u8>()) {
        let p = paeth(a, b, c);
        prop_assert!(p == a || p == b || p == c);
    }
}

#[cfg(feature = "voprf")]
proptest! {
    // Group arithmetic in debug builds: 32 cases keep the
    // property meaningful without minutes of CI time.
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn voprf_blind_evaluate_finalize_agrees_with_evaluate(
        input in prop::collection::vec(any::<u8>(), 0..=64),
        seed in any::<u8>(),
        blind_byte in 1u8..=255,
    ) {
        use rout_core_suite::voprf;
        let sk = voprf::derive_key_pair(&[seed; 32], b"property").unwrap();
        let state = voprf::blind(&input, &[blind_byte; 64]).unwrap();
        let (ev, proof) = voprf::blind_evaluate(&sk, &state.blinded_element, &[0x77u8; 64]).unwrap();
        let out = voprf::finalize(&input, &state, &ev, &sk.public_key(), &proof).unwrap();
        prop_assert_eq!(out, voprf::evaluate(&sk, &input).unwrap());
    }
}
