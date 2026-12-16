//! Apex wave4 corpus seed generator (TEST ONLY keys, public and
//! worthless — same fixed seeds as `src/test/evidence-fixtures.ts`).
//!
//! Builds the `fuzz_cms_x509_semantic` corpus seeds with the
//! production primitives + `pades_cms` assembly, then proves each
//! seed reaches the semantic-verify `Ok` path (hybrid CMS, RFC 3161
//! token, certificate parse) before writing it. Deterministic:
//! Ed25519 and ML-DSA-65 (zero hedging entropy) signatures are
//! byte-stable, so `--check <dir>` byte-compares the committed
//! corpus against a fresh generation in CI.
//!
//! Usage: `apex_wave4_seedgen [--check] <corpus-dir>`
//! Seed format: one mode byte (0 = Ed25519 cert, 1 = hybrid CMS,
//! 2 = ML-DSA-65 timestamp token, 3 = ML-DSA-65 cert, 4 = P-256
//! cert, 5 = P-256 ECDSA timestamp token) followed by DER. The
//! fuzz target hard-codes the same NOW/digests used here.

use rout_crypto_core::hash::sha256;
use rout_crypto_core::pades_cms::{
    assemble_hybrid_pades_cms, hybrid_sign, oid, parse_certificate, verify_hybrid_pades_cms,
    verify_timestamp_token,
};
use rout_crypto_core::pades_ers::{der_sort_set, der_tlv, HashAlgorithm};
use rout_crypto_core::primitives::{
    ed25519_public_key, ed25519_sign, mldsa65_public_key, mldsa65_sign, p256_public_key,
    p256_sign_sha256_der,
};

/// 2026-12-14T12:00:00Z, the fixture NOW.
const NOW: i64 = 1_797_249_600;
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const CN_OID: &str = "2.5.4.3";
const POLICY_OID: &str = "1.2.3.4.5.6";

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
        oid_der(CN_OID),
        der_tlv(0x0c, cn.as_bytes()),
    ])])])
}

fn alg_id(oid_str: &str, null_params: bool) -> Vec<u8> {
    if null_params {
        seq(&[oid_der(oid_str), der_tlv(0x05, &[])])
    } else {
        seq(&[oid_der(oid_str)])
    }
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
    fn oid(self) -> &'static str {
        match self {
            Kind::Ed25519 => oid::ED25519,
            Kind::MlDsa65 => oid::ML_DSA_65,
            // SPKI algorithm; signature algorithm is ECDSA-SHA256.
            Kind::P256 => oid::EC_PUBLIC_KEY,
        }
    }
    fn public_key(self, seed: &[u8; 32]) -> Vec<u8> {
        match self {
            Kind::Ed25519 => ed25519_public_key(seed).to_vec(),
            Kind::MlDsa65 => mldsa65_public_key(seed),
            Kind::P256 => p256_public_key(seed).expect("p256 scalar in range"),
        }
    }
    fn sign(self, seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        match self {
            Kind::Ed25519 => ed25519_sign(seed, message).to_vec(),
            Kind::MlDsa65 => mldsa65_sign(seed, &[0u8; 32], message).expect("ml-dsa sign"),
            Kind::P256 => p256_sign_sha256_der(seed, message).expect("p256 sign"),
        }
    }
}

struct TestCert {
    der: Vec<u8>,
    spki_sha256: String,
    issuer: Vec<u8>,
    serial: u64,
}

fn make_cert(
    kind: Kind,
    seed_byte: u8,
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
) -> TestCert {
    let seed = [seed_byte; 32];
    let spki = if kind == Kind::P256 {
        seq(&[
            seq(&[oid_der(kind.oid()), oid_der(oid::P256)]),
            bit_string(&kind.public_key(&seed)),
        ])
    } else {
        seq(&[
            alg_id(kind.oid(), false),
            bit_string(&kind.public_key(&seed)),
        ])
    };
    let sig_alg = if kind == Kind::P256 {
        oid::ECDSA_SHA256
    } else {
        kind.oid()
    };
    let issuer = name(issuer_cn);
    let tbs = seq(&[
        der_tlv(0xa0, &int_der(2)),
        int_der(serial),
        alg_id(sig_alg, false),
        issuer.clone(),
        seq(&[
            der_tlv(0x17, b"200101000000Z"),
            der_tlv(0x17, b"400101000000Z"),
        ]),
        name(subject_cn),
        spki.clone(),
    ]);
    let der = seq(&[
        tbs.clone(),
        alg_id(sig_alg, false),
        bit_string(&kind.sign(&seed, &tbs)),
    ]);
    let parsed = parse_certificate(&der).expect("generated cert must parse");
    TestCert {
        spki_sha256: parsed.spki_sha256(),
        der,
        issuer,
        serial,
    }
}

/// RFC 3161 token mint (mirror of `makeTestTsa().mint`, ML-DSA-65).
fn mint_token(kind: Kind, tsa: &TestCert, tsa_seed: &[u8; 32], digest: &[u8]) -> Vec<u8> {
    let tst_info = seq(&[
        int_der(1),
        oid_der(POLICY_OID),
        seq(&[alg_id(SHA256_OID, true), der_tlv(0x04, digest)]),
        int_der(42),
        der_tlv(0x18, b"20261214120000Z"),
    ]);
    let attrs_content = [
        seq(&[
            oid_der(oid::CONTENT_TYPE),
            set_of(&[oid_der(oid::TST_INFO)]),
        ]),
        seq(&[
            oid_der(oid::MESSAGE_DIGEST),
            set_of(&[der_tlv(0x04, &sha256(&tst_info))]),
        ]),
    ]
    .concat();
    let mut attrs_set = der_tlv(0xa0, &attrs_content);
    let signed_bytes = {
        let mut b = attrs_set.clone();
        b[0] = 0x31;
        b
    };
    let signer_info = seq(&[
        int_der(1),
        seq(&[tsa.issuer.clone(), int_der(tsa.serial)]),
        alg_id(SHA256_OID, true),
        std::mem::take(&mut attrs_set),
        alg_id(
            if kind == Kind::P256 {
                oid::ECDSA_SHA256
            } else {
                oid::ML_DSA_65
            },
            false,
        ),
        der_tlv(0x04, &kind.sign(tsa_seed, &signed_bytes)),
    ]);
    let signed_data = seq(&[
        int_der(1),
        set_of(&[alg_id(SHA256_OID, true)]),
        seq(&[
            oid_der(oid::TST_INFO),
            der_tlv(0xa0, &der_tlv(0x04, &tst_info)),
        ]),
        der_tlv(0xa0, &tsa.der),
        set_of(&[signer_info]),
    ]);
    seq(&[oid_der(oid::SIGNED_DATA), der_tlv(0xa0, &signed_data)])
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (check, dir) = match args.as_slice() {
        [flag, dir] if flag == "--check" => (true, dir.clone()),
        [dir] => (false, dir.clone()),
        _ => {
            eprintln!("usage: apex_wave4_seedgen [--check] <corpus-dir>");
            std::process::exit(2);
        }
    };

    let ed = make_cert(
        Kind::Ed25519,
        31,
        0x2001,
        "ROUT Test Signer CA",
        "ROUT Test Signer Ed25519",
    );
    let pq = make_cert(
        Kind::MlDsa65,
        37,
        0x2002,
        "ROUT Test Signer CA",
        "ROUT Test Signer ML-DSA-65",
    );
    let tsa = make_cert(Kind::MlDsa65, 41, 0x1234, "ROUT Test TSA", "ROUT Test TSA");
    let tsa_seed = [41u8; 32];

    let byte_range_digest = sha256(b"pdf byte range contents");
    let (ed_sig, pq_sig) = hybrid_sign(
        HashAlgorithm::Sha256,
        &byte_range_digest,
        NOW,
        &[31u8; 32],
        &[37u8; 32],
        &[0u8; 32],
    )
    .expect("hybrid sign");
    let ed_token = mint_token(Kind::MlDsa65, &tsa, &tsa_seed, &sha256(&ed_sig));
    let pq_token = mint_token(Kind::MlDsa65, &tsa, &tsa_seed, &sha256(&pq_sig));
    let cms = assemble_hybrid_pades_cms(
        HashAlgorithm::Sha256,
        &byte_range_digest,
        NOW,
        &ed.der,
        &ed_sig,
        &ed_token,
        &pq.der,
        &pq_sig,
        &pq_token,
    )
    .expect("assemble hybrid CMS");

    // Proof the seeds reach semantic-verify Ok, not just parse.
    let verified = verify_hybrid_pades_cms(
        &cms,
        HashAlgorithm::Sha256,
        &byte_range_digest,
        &[ed.spki_sha256.clone(), pq.spki_sha256.clone()],
        std::slice::from_ref(&tsa.spki_sha256),
        NOW,
    )
    .expect("hybrid CMS seed must verify");
    assert_eq!(verified.len(), 2);
    assert!(verified.iter().any(|s| s.algorithm == "Ed25519"));
    assert!(verified.iter().any(|s| s.algorithm == "ML-DSA-65"));

    let doc_digest = sha256(b"whole pdf file bytes");
    let doc_token = mint_token(Kind::MlDsa65, &tsa, &tsa_seed, &doc_digest);
    let ts = verify_timestamp_token(
        &doc_token,
        HashAlgorithm::Sha256,
        &doc_digest,
        std::slice::from_ref(&tsa.spki_sha256),
        NOW,
        300,
        Some(POLICY_OID),
        None,
    )
    .expect("timestamp token seed must verify");
    assert_eq!(ts.gen_time, NOW);
    assert_eq!(ts.policy_oid, POLICY_OID);

    let p256_cert = make_cert(
        Kind::P256,
        43,
        0x1235,
        "ROUT Test TSA",
        "ROUT Test TSA P-256",
    );
    let p256_token = mint_token(Kind::P256, &p256_cert, &[43u8; 32], &doc_digest);
    let ts_p256 = verify_timestamp_token(
        &p256_token,
        HashAlgorithm::Sha256,
        &doc_digest,
        std::slice::from_ref(&p256_cert.spki_sha256),
        NOW,
        300,
        Some(POLICY_OID),
        None,
    )
    .expect("P-256 timestamp token seed must verify");
    assert_eq!(ts_p256.signature_algorithm_oid, oid::ECDSA_SHA256);

    let seeds: [(&str, u8, &[u8]); 6] = [
        ("seed-cert-ed25519", 0, &ed.der),
        ("seed-hybrid-cms", 1, &cms),
        ("seed-timestamp-token", 2, &doc_token),
        ("seed-cert-mldsa65", 3, &pq.der),
        ("seed-cert-p256", 4, &p256_cert.der),
        ("seed-timestamp-token-p256", 5, &p256_token),
    ];
    for (name, mode, der) in seeds {
        let mut bytes = vec![mode];
        bytes.extend_from_slice(der);
        let path = format!("{dir}/{name}");
        if check {
            let committed = std::fs::read(&path).unwrap_or_else(|e| {
                panic!("cannot read committed seed {path}: {e}");
            });
            assert_eq!(
                committed, bytes,
                "committed seed {name} differs from fresh generation"
            );
            println!("SEED_OK {name} {} bytes (byte-identical)", bytes.len());
        } else {
            std::fs::create_dir_all(&dir).expect("create corpus dir");
            std::fs::write(&path, &bytes).expect("write seed");
            println!("SEED_WROTE {name} {} bytes", bytes.len());
        }
    }
    println!("APEX_WAVE4_SEEDGEN_PASS hybrid=Ok timestamp=Ok certs=Ok");
}
