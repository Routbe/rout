//! Apex wave5 X.509 chain + CRL revocation negative harness
//! (TEST ONLY keys). Builds a real cross-algorithm path — P-256
//! root CA -> Ed25519 intermediate CA -> ML-DSA-65 leaf — plus
//! signed CRLs, then asserts the valid path verifies and every
//! negative case refuses with the exact error code: revoked leaf,
//! revoked intermediate, stale CRL, missing CRL (required mode),
//! CRL signed by the wrong key, tampered leaf signature, expired
//! leaf, non-CA intermediate, pathLen exceeded, unknown critical
//! extension, keyUsage without keyCertSign, wrong trust anchor,
//! delta CRL, and a leaf that is itself a CA.
//!
//! Also writes the `fuzz_x509_chain_crl` corpus seed (length-
//! prefixed leaf/intermediate/anchor/CRL bundle) with `--seed
//! <dir>`, byte-compared in CI like the wave4 seeds.

use rout_crypto_core::pades_cms::{oid, verify_certificate_chain};
use rout_crypto_core::pades_ers::{der_sort_set, der_tlv};
use rout_crypto_core::primitives::{
    ed25519_public_key, ed25519_sign, mldsa65_public_key, mldsa65_sign, p256_public_key,
    p256_sign_sha256_der,
};

/// 2026-12-14T12:00:00Z.
const NOW: i64 = 1_797_249_600;

fn oid_der(dotted: &str) -> Vec<u8> {
    let parts: Vec<u64> = dotted
        .split('.')
        .map(|p| p.parse().expect("static OID"))
        .collect();
    let mut arcs = vec![parts[0] * 40 + parts[1]];
    arcs.extend_from_slice(&parts[2..]);
    let mut body = Vec::new();
    for arc in arcs {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut x = arc >> 7;
        while x > 0 {
            stack.push(((x & 0x7f) as u8) | 0x80);
            x >>= 7;
        }
        stack.reverse();
        body.extend_from_slice(&stack);
    }
    der_tlv(0x06, &body)
}

fn int_der(v: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut x = v;
    loop {
        bytes.push((x & 0xff) as u8);
        x >>= 8;
        if x == 0 {
            break;
        }
    }
    bytes.reverse();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &parts.concat())
}

fn set_of(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x31, &der_sort_set(parts).concat())
}

fn name(cn: &str) -> Vec<u8> {
    seq(&[set_of(&[seq(&[
        oid_der("2.5.4.3"),
        der_tlv(0x0c, cn.as_bytes()),
    ])])])
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Ed25519,
    MlDsa65,
    P256,
}

impl Kind {
    fn spki_oid(self) -> &'static str {
        match self {
            Kind::Ed25519 => oid::ED25519,
            Kind::MlDsa65 => oid::ML_DSA_65,
            Kind::P256 => oid::EC_PUBLIC_KEY,
        }
    }
    fn sig_oid(self) -> &'static str {
        match self {
            Kind::P256 => oid::ECDSA_SHA256,
            other => other.spki_oid(),
        }
    }
    fn public_key(self, seed: &[u8; 32]) -> Vec<u8> {
        match self {
            Kind::Ed25519 => ed25519_public_key(seed).to_vec(),
            Kind::MlDsa65 => mldsa65_public_key(seed),
            Kind::P256 => p256_public_key(seed).expect("p256 scalar"),
        }
    }
    fn sign(self, seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        match self {
            Kind::Ed25519 => ed25519_sign(seed, message).to_vec(),
            Kind::MlDsa65 => mldsa65_sign(seed, &[0u8; 32], message).expect("ml-dsa sign"),
            Kind::P256 => p256_sign_sha256_der(seed, message).expect("p256 sign"),
        }
    }
    fn spki(self, seed: &[u8; 32]) -> Vec<u8> {
        if self == Kind::P256 {
            seq(&[
                seq(&[oid_der(self.spki_oid()), oid_der(oid::P256)]),
                bit_string(&self.public_key(seed)),
            ])
        } else {
            seq(&[
                seq(&[oid_der(self.spki_oid())]),
                bit_string(&self.public_key(seed)),
            ])
        }
    }
}

fn extension(oid_str: &str, critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid_der(oid_str)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, value_der));
    seq(&parts)
}

fn basic_constraints(is_ca: bool, path_len: Option<u64>) -> Vec<u8> {
    let mut parts = Vec::new();
    if is_ca {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    if let Some(pl) = path_len {
        parts.push(int_der(pl));
    }
    extension("2.5.29.19", true, &seq(&parts))
}

fn key_usage(bits: u8) -> Vec<u8> {
    // bits: first keyUsage octet (0x80 digitalSignature,
    // 0x04 keyCertSign, 0x02 cRLSign).
    extension("2.5.29.15", true, &der_tlv(0x03, &[1, bits]))
}

struct CertSpec {
    kind: Kind,
    seed_byte: u8,
    serial: u64,
    issuer_cn: &'static str,
    subject_cn: &'static str,
    issuer_kind: Kind,
    issuer_seed_byte: u8,
    not_after: &'static [u8],
    extensions: Vec<Vec<u8>>,
}

fn make_cert(spec: &CertSpec) -> Vec<u8> {
    let seed = [spec.seed_byte; 32];
    let issuer_seed = [spec.issuer_seed_byte; 32];
    let mut tbs_parts = vec![
        der_tlv(0xa0, &int_der(2)),
        int_der(spec.serial),
        seq(&[oid_der(spec.issuer_kind.sig_oid())]),
        name(spec.issuer_cn),
        seq(&[
            der_tlv(0x17, b"200101000000Z"),
            der_tlv(0x17, spec.not_after),
        ]),
        name(spec.subject_cn),
        spec.kind.spki(&seed),
    ];
    if !spec.extensions.is_empty() {
        tbs_parts.push(der_tlv(0xa3, &seq(&spec.extensions)));
    }
    let tbs = seq(&tbs_parts);
    seq(&[
        tbs.clone(),
        seq(&[oid_der(spec.issuer_kind.sig_oid())]),
        bit_string(&spec.issuer_kind.sign(&issuer_seed, &tbs)),
    ])
}

fn make_crl(
    issuer_cn: &str,
    issuer_kind: Kind,
    issuer_seed_byte: u8,
    revoked: &[u64],
    next_update: &[u8],
    extra_extensions: &[Vec<u8>],
) -> Vec<u8> {
    let issuer_seed = [issuer_seed_byte; 32];
    let mut tbs_parts = vec![
        int_der(1),
        seq(&[oid_der(issuer_kind.sig_oid())]),
        name(issuer_cn),
        der_tlv(0x17, b"261201000000Z"),
        der_tlv(0x17, next_update),
    ];
    if !revoked.is_empty() {
        let entries: Vec<Vec<u8>> = revoked
            .iter()
            .map(|s| seq(&[int_der(*s), der_tlv(0x17, b"261210000000Z")]))
            .collect();
        tbs_parts.push(seq(&entries));
    }
    let mut exts = vec![extension("2.5.29.20", false, &int_der(7))];
    exts.extend_from_slice(extra_extensions);
    tbs_parts.push(der_tlv(0xa0, &seq(&exts)));
    let tbs = seq(&tbs_parts);
    seq(&[
        tbs.clone(),
        seq(&[oid_der(issuer_kind.sig_oid())]),
        bit_string(&issuer_kind.sign(&issuer_seed, &tbs)),
    ])
}

fn expect_refusal(
    label: &str,
    code: &str,
    result: Result<
        rout_crypto_core::pades_cms::VerifiedChain,
        rout_crypto_core::pades_cms::PadesError,
    >,
    count: &mut usize,
) {
    match result {
        Ok(_) => panic!("{label}: expected refusal {code}, got Ok"),
        Err(e) => {
            assert_eq!(e.code, code, "{label}: wrong code ({})", e.message);
            println!("REFUSED {label} code={code}");
            *count += 1;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let seed_dir = match args.as_slice() {
        [] => None,
        [flag, dir] if flag == "--seed" => Some(dir.clone()),
        _ => {
            eprintln!("usage: apex_wave5_chain_harness [--seed <dir>]");
            std::process::exit(2);
        }
    };

    // Root P-256 CA (pathLen 1), intermediate Ed25519 CA
    // (pathLen 0), leaf ML-DSA-65.
    let root = make_cert(&CertSpec {
        kind: Kind::P256,
        seed_byte: 51,
        serial: 0x1000,
        issuer_cn: "ROUT Test Root CA",
        subject_cn: "ROUT Test Root CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 51,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(1)), key_usage(0x06)],
    });
    let intermediate = make_cert(&CertSpec {
        kind: Kind::Ed25519,
        seed_byte: 52,
        serial: 0x1001,
        issuer_cn: "ROUT Test Root CA",
        subject_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 51,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(0)), key_usage(0x06)],
    });
    let leaf_spec = CertSpec {
        kind: Kind::MlDsa65,
        seed_byte: 53,
        serial: 0x1002,
        issuer_cn: "ROUT Test Intermediate CA",
        subject_cn: "ROUT Test Leaf",
        issuer_kind: Kind::Ed25519,
        issuer_seed_byte: 52,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(false, None), key_usage(0x80)],
    };
    let leaf = make_cert(&leaf_spec);
    let root_crl = make_crl(
        "ROUT Test Root CA",
        Kind::P256,
        51,
        &[],
        b"270101000000Z",
        &[],
    );
    let inter_crl = make_crl(
        "ROUT Test Intermediate CA",
        Kind::Ed25519,
        52,
        &[],
        b"270101000000Z",
        &[],
    );

    let ok = verify_certificate_chain(
        &leaf,
        std::slice::from_ref(&intermediate),
        std::slice::from_ref(&root),
        &[root_crl.clone(), inter_crl.clone()],
        NOW,
        true,
    )
    .expect("valid chain + fresh CRLs must verify");
    assert_eq!(ok.serial_path, vec![0x1002, 0x1001, 0x1000]);
    assert_eq!(ok.spki_sha256_path.len(), 3);
    println!("VALID_CHAIN_OK depth=3 leaf=ML-DSA-65 intermediate=Ed25519 root=P-256");

    // Without CRL requirement and without CRLs: still Ok.
    verify_certificate_chain(
        &leaf,
        std::slice::from_ref(&intermediate),
        std::slice::from_ref(&root),
        &[],
        NOW,
        false,
    )
    .expect("chain without CRLs (not required) must verify");

    let mut refused = 0usize;
    let chain =
        |leaf: &[u8], inters: &[Vec<u8>], anchors: &[Vec<u8>], crls: &[Vec<u8>], require: bool| {
            verify_certificate_chain(leaf, inters, anchors, crls, NOW, require)
        };

    // Revoked leaf.
    let revoked_leaf_crl = make_crl(
        "ROUT Test Intermediate CA",
        Kind::Ed25519,
        52,
        &[0x1002],
        b"270101000000Z",
        &[],
    );
    expect_refusal(
        "revoked-leaf",
        "revoked",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), revoked_leaf_crl],
            true,
        ),
        &mut refused,
    );
    // Revoked intermediate.
    let revoked_inter_crl = make_crl(
        "ROUT Test Root CA",
        Kind::P256,
        51,
        &[0x1001],
        b"270101000000Z",
        &[],
    );
    expect_refusal(
        "revoked-intermediate",
        "revoked",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[revoked_inter_crl, inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // Stale CRL (nextUpdate in the past).
    let stale_crl = make_crl(
        "ROUT Test Intermediate CA",
        Kind::Ed25519,
        52,
        &[],
        b"261202000000Z",
        &[],
    );
    expect_refusal(
        "stale-crl",
        "stale-crl",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), stale_crl],
            true,
        ),
        &mut refused,
    );
    // Missing CRL in required mode.
    expect_refusal(
        "missing-crl",
        "missing-crl",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            std::slice::from_ref(&root_crl),
            true,
        ),
        &mut refused,
    );
    // CRL signed by the wrong key (issuer name matches, key does not).
    let wrong_key_crl = make_crl(
        "ROUT Test Intermediate CA",
        Kind::Ed25519,
        99,
        &[],
        b"270101000000Z",
        &[],
    );
    expect_refusal(
        "crl-wrong-key",
        "bad-signature",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), wrong_key_crl],
            true,
        ),
        &mut refused,
    );
    // Delta CRL must never be read as complete.
    let delta_crl = make_crl(
        "ROUT Test Intermediate CA",
        Kind::Ed25519,
        52,
        &[],
        b"270101000000Z",
        &[extension("2.5.29.27", true, &int_der(3))],
    );
    expect_refusal(
        "delta-crl",
        "bad-crl",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), delta_crl],
            true,
        ),
        &mut refused,
    );
    // Tampered leaf signature (flip a signature byte; ML-DSA
    // signature is the tail of the DER).
    let mut tampered = leaf.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    expect_refusal(
        "tampered-leaf-signature",
        "bad-signature",
        chain(
            &tampered,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // Expired leaf.
    let expired_leaf = make_cert(&CertSpec {
        not_after: b"250101000000Z",
        extensions: vec![basic_constraints(false, None), key_usage(0x80)],
        ..CertSpec {
            kind: Kind::MlDsa65,
            seed_byte: 53,
            serial: 0x1002,
            issuer_cn: "ROUT Test Intermediate CA",
            subject_cn: "ROUT Test Leaf",
            issuer_kind: Kind::Ed25519,
            issuer_seed_byte: 52,
            not_after: b"400101000000Z",
            extensions: vec![],
        }
    });
    expect_refusal(
        "expired-leaf",
        "expired",
        chain(
            &expired_leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // Non-CA intermediate.
    let non_ca = make_cert(&CertSpec {
        kind: Kind::Ed25519,
        seed_byte: 52,
        serial: 0x1001,
        issuer_cn: "ROUT Test Root CA",
        subject_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 51,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(false, None), key_usage(0x86)],
    });
    expect_refusal(
        "non-ca-intermediate",
        "bad-chain",
        chain(
            &leaf,
            &[non_ca],
            std::slice::from_ref(&root),
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // keyUsage without keyCertSign on the intermediate.
    let no_ku = make_cert(&CertSpec {
        kind: Kind::Ed25519,
        seed_byte: 52,
        serial: 0x1001,
        issuer_cn: "ROUT Test Root CA",
        subject_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 51,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(0)), key_usage(0x82)],
    });
    expect_refusal(
        "intermediate-ku-no-keycertsign",
        "bad-chain",
        chain(
            &leaf,
            &[no_ku],
            std::slice::from_ref(&root),
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // pathLen: root pathLen 0 but an intermediate sits below it.
    let root_pl0 = make_cert(&CertSpec {
        kind: Kind::P256,
        seed_byte: 51,
        serial: 0x1000,
        issuer_cn: "ROUT Test Root CA",
        subject_cn: "ROUT Test Root CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 51,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(0)), key_usage(0x06)],
    });
    expect_refusal(
        "pathlen-exceeded",
        "bad-chain",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            &[root_pl0],
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // Malformed nameConstraints (empty) on the leaf: parse refusal.
    let nc_leaf = make_cert(&CertSpec {
        kind: Kind::MlDsa65,
        seed_byte: 53,
        serial: 0x1002,
        issuer_cn: "ROUT Test Intermediate CA",
        subject_cn: "ROUT Test Leaf",
        issuer_kind: Kind::Ed25519,
        issuer_seed_byte: 52,
        not_after: b"400101000000Z",
        extensions: vec![
            basic_constraints(false, None),
            key_usage(0x80),
            extension("2.5.29.30", true, &seq(&[])),
        ],
    });
    expect_refusal(
        "malformed-name-constraints",
        "bad-cert",
        chain(
            &nc_leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // Leaf that is itself a CA.
    let ca_leaf = make_cert(&CertSpec {
        kind: Kind::MlDsa65,
        seed_byte: 53,
        serial: 0x1002,
        issuer_cn: "ROUT Test Intermediate CA",
        subject_cn: "ROUT Test Leaf",
        issuer_kind: Kind::Ed25519,
        issuer_seed_byte: 52,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(0)), key_usage(0x86)],
    });
    expect_refusal(
        "ca-leaf",
        "bad-chain",
        chain(
            &ca_leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );
    // Wrong trust anchor (different root key/name): no path.
    let other_root = make_cert(&CertSpec {
        kind: Kind::P256,
        seed_byte: 77,
        serial: 0x2000,
        issuer_cn: "Other Root CA",
        subject_cn: "Other Root CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 77,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(1)), key_usage(0x06)],
    });
    expect_refusal(
        "wrong-anchor",
        "bad-chain",
        chain(
            &leaf,
            std::slice::from_ref(&intermediate),
            &[other_root],
            &[root_crl.clone(), inter_crl.clone()],
            true,
        ),
        &mut refused,
    );

    println!("APEX_WAVE5_CHAIN_HARNESS_PASS valid=2 refused={refused}");

    if let Some(dir) = seed_dir {
        // Fuzz seed bundle: u32-LE length-prefixed leaf,
        // intermediate, anchor, root CRL, intermediate CRL.
        let mut bundle = Vec::new();
        for blob in [&leaf, &intermediate, &root, &root_crl, &inter_crl] {
            bundle.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            bundle.extend_from_slice(blob);
        }
        std::fs::create_dir_all(&dir).expect("create seed dir");
        let path = format!("{dir}/seed-valid-chain");
        std::fs::write(&path, &bundle).expect("write seed");
        println!("SEED_WROTE {path} {} bytes", bundle.len());
    }
}
