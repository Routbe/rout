//! Apex wave6 opt-in CMS chain profile harness (TEST ONLY keys).
//!
//! Builds a real hybrid PAdES CMS whose Ed25519 + ML-DSA-65 signer
//! certificates are leaves under an Ed25519 intermediate CA under a
//! P-256 root anchor, with signed CRLs and ML-DSA-65 signature
//! timestamps (TSA SPKI-pinned, as in the default profile). Then:
//! default pinning verify passes; the opt-in chain profile passes
//! with fresh CRLs (both signer paths depth 3, leaf SPKI == pinned
//! SPKI); and every negative case refuses with the exact code
//! WHILE default pinning still passes, proving the chain gate is
//! really wired in and adds refusal power: revoked Ed25519 leaf,
//! revoked ML-DSA-65 leaf, revoked intermediate, missing CRL in
//! require mode, stale CRL, wrong anchor, empty anchor set.
//! Also: require_crl=false with no CRLs passes (explicit opt-in
//! semantics), and a tampered ByteRange digest refuses in the
//! pinning gate before any chain work.

use rout_crypto_core::hash::sha256;
use rout_crypto_core::pades_cms::{
    assemble_hybrid_pades_cms, hybrid_sign, oid, parse_certificate, verify_hybrid_pades_cms,
    verify_hybrid_pades_cms_with_chain, CmsChainPolicy, PadesError, VerifiedPadesSignerWithChain,
};
use rout_crypto_core::pades_ers::{der_sort_set, der_tlv, HashAlgorithm};
use rout_crypto_core::primitives::{
    ed25519_public_key, ed25519_sign, mldsa65_public_key, mldsa65_sign, p256_public_key,
    p256_sign_sha256_der,
};

const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const POLICY_OID: &str = "1.2.3.4.5.6";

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

/// RFC 3161 token mint (mirror of `makeTestTsa().mint`, ML-DSA-65).
fn mint_token(
    tsa_der: &[u8],
    tsa_issuer: &[u8],
    tsa_serial: u64,
    tsa_seed: &[u8; 32],
    digest: &[u8],
) -> Vec<u8> {
    let tst_info = seq(&[
        int_der(1),
        oid_der(POLICY_OID),
        seq(&[
            seq(&[oid_der(SHA256_OID), der_tlv(0x05, &[])]),
            der_tlv(0x04, digest),
        ]),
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
        seq(&[tsa_issuer.to_vec(), int_der(tsa_serial)]),
        seq(&[oid_der(SHA256_OID), der_tlv(0x05, &[])]),
        std::mem::take(&mut attrs_set),
        seq(&[oid_der(oid::ML_DSA_65)]),
        der_tlv(0x04, &Kind::MlDsa65.sign(tsa_seed, &signed_bytes)),
    ]);
    let signed_data = seq(&[
        int_der(1),
        set_of(&[seq(&[oid_der(SHA256_OID), der_tlv(0x05, &[])])]),
        seq(&[
            oid_der(oid::TST_INFO),
            der_tlv(0xa0, &der_tlv(0x04, &tst_info)),
        ]),
        der_tlv(0xa0, tsa_der),
        set_of(&[signer_info]),
    ]);
    seq(&[oid_der(oid::SIGNED_DATA), der_tlv(0xa0, &signed_data)])
}

fn expect_refusal(
    label: &str,
    code: &str,
    result: Result<Vec<VerifiedPadesSignerWithChain>, PadesError>,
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
    // P-256 root anchor -> Ed25519 intermediate CA -> signer leaves.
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
    let leaf = |kind: Kind, seed_byte: u8, serial: u64, cn: &'static str| {
        make_cert(&CertSpec {
            kind,
            seed_byte,
            serial,
            issuer_cn: "ROUT Test Intermediate CA",
            subject_cn: cn,
            issuer_kind: Kind::Ed25519,
            issuer_seed_byte: 52,
            not_after: b"400101000000Z",
            extensions: vec![basic_constraints(false, None), key_usage(0x80)],
        })
    };
    let ed_leaf = leaf(Kind::Ed25519, 31, 0x2001, "ROUT Test Signer Ed25519");
    let pq_leaf = leaf(Kind::MlDsa65, 37, 0x2002, "ROUT Test Signer ML-DSA-65");
    // TSA: self-signed ML-DSA-65, SPKI-pinned only (chain GAP).
    let tsa = make_cert(&CertSpec {
        kind: Kind::MlDsa65,
        seed_byte: 41,
        serial: 0x1234,
        issuer_cn: "ROUT Test TSA",
        subject_cn: "ROUT Test TSA",
        issuer_kind: Kind::MlDsa65,
        issuer_seed_byte: 41,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(false, None), key_usage(0x80)],
    });
    let spki = |der: &[u8]| parse_certificate(der).expect("cert parses").spki_sha256();
    let signer_pins = vec![spki(&ed_leaf), spki(&pq_leaf)];
    let tsa_pins = vec![spki(&tsa)];

    let digest = sha256(b"pdf byte range contents");
    let (ed_sig, pq_sig) = hybrid_sign(
        HashAlgorithm::Sha256,
        &digest,
        NOW,
        &[31u8; 32],
        &[37u8; 32],
        &[0u8; 32],
    )
    .expect("hybrid sign");
    let tsa_issuer = name("ROUT Test TSA");
    let ed_token = mint_token(
        &tsa,
        &tsa_issuer,
        0x1234,
        &[41u8; 32],
        &HashAlgorithm::Sha256.digest(&ed_sig),
    );
    let pq_token = mint_token(
        &tsa,
        &tsa_issuer,
        0x1234,
        &[41u8; 32],
        &HashAlgorithm::Sha256.digest(&pq_sig),
    );
    let cms = assemble_hybrid_pades_cms(
        HashAlgorithm::Sha256,
        &digest,
        NOW,
        &ed_leaf,
        &ed_sig,
        &ed_token,
        &pq_leaf,
        &pq_sig,
        &pq_token,
    )
    .expect("assemble hybrid CMS");

    // Default profile: pinning only, passes.
    let pinned = verify_hybrid_pades_cms(
        &cms,
        HashAlgorithm::Sha256,
        &digest,
        &signer_pins,
        &tsa_pins,
        NOW,
    )
    .expect("default pinning verify must pass");
    assert_eq!(pinned.len(), 2);
    println!("PINNING_OK signers=2");

    let root_crl = |revoked: &[u64]| {
        make_crl(
            "ROUT Test Root CA",
            Kind::P256,
            51,
            revoked,
            b"270101000000Z",
            &[],
        )
    };
    let inter_crl = |revoked: &[u64], next: &[u8]| {
        make_crl(
            "ROUT Test Intermediate CA",
            Kind::Ed25519,
            52,
            revoked,
            next,
            &[],
        )
    };
    let run = |anchors: &[Vec<u8>], crls: &[Vec<u8>], require: bool| {
        let policy = CmsChainPolicy {
            trust_anchors: anchors,
            intermediates: std::slice::from_ref(&intermediate),
            crls,
            require_crl: require,
        };
        verify_hybrid_pades_cms_with_chain(
            &cms,
            HashAlgorithm::Sha256,
            &digest,
            &signer_pins,
            &tsa_pins,
            NOW,
            &policy,
        )
    };
    let anchors = vec![root.clone()];
    let fresh = vec![root_crl(&[]), inter_crl(&[], b"270101000000Z")];

    // Opt-in profile: both signer paths validate to the anchor.
    let verified = run(&anchors, &fresh, true).expect("chain profile must pass");
    assert_eq!(verified.len(), 2);
    for v in &verified {
        assert_eq!(v.chain.serial_path.len(), 3, "leaf->intermediate->anchor");
        assert_eq!(v.chain.serial_path[1], 0x1001);
        assert_eq!(v.chain.serial_path[2], 0x1000);
        assert_eq!(v.chain.spki_sha256_path[0], v.signer.spki_sha256);
        assert!(signer_pins.contains(&v.signer.spki_sha256));
    }
    let serials: Vec<u128> = verified.iter().map(|v| v.chain.serial_path[0]).collect();
    assert!(serials.contains(&0x2001) && serials.contains(&0x2002));
    println!("CHAIN_PROFILE_OK signers=2 depth=3 require_crl=true");

    // Explicit opt-in semantics: no CRL requirement, none supplied.
    run(&anchors, &[], false).expect("chain without CRLs (not required) must pass");
    println!("CHAIN_PROFILE_OK require_crl=false crls=0");

    let mut refused = 0usize;
    // Each negative case: pinning still passes (checked above for
    // the same CMS), the chain gate is what refuses.
    expect_refusal(
        "revoked-ed-leaf",
        "revoked",
        run(
            &anchors,
            &[root_crl(&[]), inter_crl(&[0x2001], b"270101000000Z")],
            true,
        ),
        &mut refused,
    );
    expect_refusal(
        "revoked-pq-leaf",
        "revoked",
        run(
            &anchors,
            &[root_crl(&[]), inter_crl(&[0x2002], b"270101000000Z")],
            true,
        ),
        &mut refused,
    );
    expect_refusal(
        "revoked-intermediate",
        "revoked",
        run(
            &anchors,
            &[root_crl(&[0x1001]), inter_crl(&[], b"270101000000Z")],
            true,
        ),
        &mut refused,
    );
    expect_refusal(
        "missing-crl",
        "missing-crl",
        run(&anchors, &[], true),
        &mut refused,
    );
    expect_refusal(
        "stale-crl",
        "stale-crl",
        run(
            &anchors,
            &[root_crl(&[]), inter_crl(&[], b"261210000000Z")],
            true,
        ),
        &mut refused,
    );
    // Wrong anchor: a different self-signed root with the same
    // subject name but another key -> link signature fails.
    let wrong_root = make_cert(&CertSpec {
        kind: Kind::P256,
        seed_byte: 61,
        serial: 0x1000,
        issuer_cn: "ROUT Test Root CA",
        subject_cn: "ROUT Test Root CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 61,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(1)), key_usage(0x06)],
    });
    expect_refusal(
        "wrong-anchor",
        "bad-signature",
        run(&[wrong_root], &fresh, true),
        &mut refused,
    );
    expect_refusal(
        "empty-anchors",
        "bad-chain",
        run(&[], &fresh, true),
        &mut refused,
    );

    // Pinning gate still first: tampered digest refuses even with
    // a perfect chain policy.
    let policy = CmsChainPolicy {
        trust_anchors: &anchors,
        intermediates: std::slice::from_ref(&intermediate),
        crls: &fresh,
        require_crl: true,
    };
    let tampered = verify_hybrid_pades_cms_with_chain(
        &cms,
        HashAlgorithm::Sha256,
        &sha256(b"other bytes"),
        &signer_pins,
        &tsa_pins,
        NOW,
        &policy,
    );
    expect_refusal("tampered-digest", "bad-cms", tampered, &mut refused);

    assert_eq!(refused, 8);
    println!("APEX_WAVE6_CMS_CHAIN_PASS pinning=Ok chain=Ok refused={refused}");
}
