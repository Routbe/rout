//! Known-answer tests against independent vectors, exercising
//! exactly the production verification functions.
//!
//! - ML-DSA-65: NIST ACVP FIPS204 subset (vsId 42) in
//!   `vectors/acvp-ml-dsa-65.json` — keyGen seed -> pk/sk hashes,
//!   sigVer valid + invalid (too many hints / modified message /
//!   modified signature). ACVP sigVer here is the internal
//!   interface, so it runs through fips204's `verify_internal`
//!   (dev-only `acvp-internal` feature)
//!   in tests only; production external verify (with context) is
//!   additionally proven to reject that internal signature as an
//!   external message, and the manifest tests sign/verify through
//!   the external path end to end.
//! - Ed25519: Wycheproof `testvectors_v1/ed25519_test.json`
//!   subset (C2SP/wycheproof, read 2026-12-27): valid tcId 1/3,
//!   invalid tcId 10 (special r/s), tcId 151 (invalid R encoding),
//!   and small/mixed-order public keys tcId 152/153/160 whose
//!   Wycheproof result is "acceptable" under cofactored
//!   verification but which `verify_strict` must refuse — that
//!   stricter policy is the point of the production check.
#![forbid(unsafe_code)]

use rout_manifest_verify::{verify_ed25519_strict, verify_ml_dsa_65};
use sha2::{Digest, Sha256};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn acvp_fips204_ml_dsa_65_kat() {
    use fips204::traits::{KeyGen, SerDes};
    // No JSON parser in this crate's graph at all (wave2 Task B):
    // the vector file is a fixed fixture, fields are extracted by
    // exact key search and every value is length-checked below.
    let vectors = include_str!("vectors/acvp-ml-dsa-65.json");
    let field = |key: &str, from: usize| -> &str {
        let needle = format!("\"{key}\": \"");
        let start = vectors[from..]
            .find(&needle)
            .map(|i| from + i + needle.len())
            .expect("vector field present");
        let end = vectors[start..]
            .find('"')
            .map(|i| start + i)
            .expect("field end");
        &vectors[start..end]
    };

    // keyGen: seed -> exact pk/sk (compared by hash so the vector
    // file stays small; hashes computed from the ACVP pk/sk).
    let seed: [u8; 32] = unhex(field("seed", 0)).try_into().expect("seed len");
    let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&seed);
    assert_eq!(hex(&Sha256::digest(pk.into_bytes())), field("pk_sha256", 0));
    assert_eq!(hex(&Sha256::digest(sk.into_bytes())), field("sk_sha256", 0));

    // sigVer internal interface.
    let sigver_at = vectors.find("\"sigver\"").expect("sigver section");
    let pk_bytes: [u8; 1952] = unhex(field("pk", sigver_at)).try_into().expect("pk len");
    let pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).expect("pk parses");
    let valid_at = vectors.find("\"valid\"").expect("valid section");
    let message = unhex(field("message", valid_at));
    let signature: [u8; 3309] = unhex(field("signature", valid_at))
        .try_into()
        .expect("sig len");
    #[allow(deprecated)]
    {
        assert!(
            pk.verify_internal(&message, &signature),
            "ACVP valid sigVer must verify"
        );
        // Invalid cases follow the valid one in file order
        // (tcIds 16, 17, 18 per the provenance note).
        let mut cursor = vectors.find("\"invalid\"").expect("invalid section");
        for tc_id in [16, 17, 18] {
            let message = unhex(field("message", cursor));
            let signature: [u8; 3309] = unhex(field("signature", cursor))
                .try_into()
                .expect("sig len");
            assert!(
                !pk.verify_internal(&message, &signature),
                "ACVP invalid sigVer tcId {tc_id} must refuse"
            );
            cursor = vectors[cursor..]
                .find("\"signature\"")
                .map(|i| cursor + i + 1)
                .expect("advance cursor");
            // Move past this case's signature value.
            cursor = vectors[cursor..]
                .find("\"tcId\"")
                .map(|i| cursor + i)
                .unwrap_or(vectors.len());
        }
    }
    // Domain separation: the internal-interface signature must not
    // verify through the production external path (context-bound)
    // over the same bytes.
    assert!(verify_ml_dsa_65(&pk_bytes, &message, b"rout-manifest-v3", &signature).is_err());
    assert!(verify_ml_dsa_65(&pk_bytes, &message, &[], &signature).is_err());
    // Oversized context refuses before verification.
    assert!(verify_ml_dsa_65(&pk_bytes, &message, &[0u8; 256], &signature).is_err());
}

struct WycheproofCase {
    tc_id: u32,
    pk: &'static str,
    msg: &'static str,
    sig: &'static str,
    /// Production policy: strict verification result.
    strict_valid: bool,
}

#[test]
fn wycheproof_ed25519_subset_strict() {
    let cases = [
        // Valid (google-wycheproof group, pk 7d4d...).
        WycheproofCase {
            tc_id: 1,
            pk: "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
            msg: "",
            sig: "d4fbdb52bfa726b44d1786a8c0d171c3e62ca83c9e5bbe63de0bb2483f8fd6cc1429ab72cafc41ab56af02ff8fcc43b99bfe4c7ae940f60f38ebaa9d311c4007",
            strict_valid: true,
        },
        WycheproofCase {
            tc_id: 3,
            pk: "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
            msg: "54657374",
            sig: "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d",
            strict_valid: true,
        },
        // Invalid: special values for r and s.
        WycheproofCase {
            tc_id: 10,
            pk: "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
            msg: "3f",
            sig: "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            strict_valid: false,
        },
        // Invalid encoding: R encodes y=1 with sign bit of x set.
        WycheproofCase {
            tc_id: 151,
            pk: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            msg: "313233343030",
            sig: "0100000000000000000000000000000000000000000000000000000000000080c803ee1f2342aa96ff698a393d1ab5e66f3eda101d6d120b394c3fd32c117d0a",
            strict_valid: false,
        },
        // Small-order public key (identity): Wycheproof
        // "acceptable" (cofactored), strict must refuse. This is
        // the universal-forgery key.
        WycheproofCase {
            tc_id: 152,
            pk: "0100000000000000000000000000000000000000000000000000000000000000",
            msg: "6d657373616765",
            sig: "58666666666666666666666666666666666666666666666666666666666666660100000000000000000000000000000000000000000000000000000000000000",
            strict_valid: false,
        },
        // Small-order torsion point (order 8): acceptable/strict-refuse.
        WycheproofCase {
            tc_id: 153,
            pk: "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            msg: "746f7273696f6e2d312d3134",
            sig: "b63dd4baa9c75ea9f3f1021ada3bf7dd6872e4cfbdac9653965ef78c4be9845d27df2ce4101220ec96bc5ccbcefa1336871b76e6ef52a0fb35745bb187b1a10d",
            strict_valid: false,
        },
        // Mixed-order public key: acceptable/strict-refuse.
        WycheproofCase {
            tc_id: 160,
            pk: "15deb30729eb3e465c88f11b57d0c8d36eb0f670c3b22d2f80ea6049eeb2c23b",
            msg: "6d697865642d6f726465722d302d312d38",
            sig: "49b0d4daf5493b98c7220f7b785fdf10f4befad3262e00f2cd6813c90d1319f6a7c6c0d69149f691d0c6b428642bb08d7046e0abff7e68e6b83547129f51080b",
            strict_valid: false,
        },
    ];
    for case in cases {
        let pk: [u8; 32] = unhex(case.pk).try_into().expect("pk len");
        let sig: [u8; 64] = unhex(case.sig).try_into().expect("sig len");
        let result = verify_ed25519_strict(&pk, &unhex(case.msg), &sig);
        assert_eq!(
            result.is_ok(),
            case.strict_valid,
            "Wycheproof tcId {} strict result mismatch",
            case.tc_id
        );
    }
}
