//! Property tests over the pure core. Deterministic seeds via
//! proptest's default RNG persistence off in CI; failures shrink
//! to minimal counterexamples.

use proptest::prelude::*;
use rout_core_suite::encoding::{decode_share, encode_share};
use rout_core_suite::gf256;
use rout_core_suite::ledger::{pad, padme, unpad};
use rout_core_suite::pdfsign::validate_ranges;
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
