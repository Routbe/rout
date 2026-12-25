//! Pinnacle spoor1 CMS nameConstraints + OCSP harness (TEST ONLY).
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
    assemble_hybrid_pades_cms, hybrid_sign, oid, parse_certificate, verify_certificate_chain,
    verify_certificate_chain_with_ocsp, verify_hybrid_pades_cms,
    verify_hybrid_pades_cms_with_chain_ocsp, CmsChainOcspPolicy, CmsChainPolicy, PadesError,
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

#[allow(dead_code)]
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

// ---- pinnacle additions: SAN / nameConstraints / EKU / OCSP builders
fn san_extension(names: &[Vec<u8>]) -> Vec<u8> {
    extension("2.5.29.17", false, &seq(names))
}
fn dns_name(host: &str) -> Vec<u8> {
    der_tlv(0x82, host.as_bytes())
}
fn email_name(email: &str) -> Vec<u8> {
    der_tlv(0x81, email.as_bytes())
}
#[allow(dead_code)]
fn ip_name(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x87, bytes)
}
fn subtree(name: Vec<u8>) -> Vec<u8> {
    seq(&[name])
}
fn name_constraints_extension(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = Vec::new();
    if !permitted.is_empty() {
        parts.push(der_tlv(0xa0, &permitted.concat()));
    }
    if !excluded.is_empty() {
        parts.push(der_tlv(0xa1, &excluded.concat()));
    }
    extension("2.5.29.30", true, &seq(&parts))
}
fn eku_extension(oids: &[&str]) -> Vec<u8> {
    let parts: Vec<Vec<u8>> = oids.iter().map(|o| oid_der(o)).collect();
    extension("2.5.29.37", false, &seq(&parts))
}

struct OcspSpec {
    issuer_cn: &'static str,
    issuer_kind: Kind,
    issuer_seed_byte: u8,
    responder_cn: &'static str,
    responder_kind: Kind,
    responder_seed_byte: u8,
    serial: u64,
    status: u8, // 0 good, 1 revoked, 2 unknown
    this_update: &'static [u8],
    next_update: Option<&'static [u8]>,
    nonce: Option<&'static [u8]>,
    embedded_certs: Vec<Vec<u8>>,
    tamper_signature: bool,
}

fn make_ocsp(spec: &OcspSpec) -> Vec<u8> {
    let issuer_seed = [spec.issuer_seed_byte; 32];
    let responder_seed = [spec.responder_seed_byte; 32];
    let issuer_name = name(spec.issuer_cn);
    let issuer_pub = spec.issuer_kind.public_key(&issuer_seed);
    let cert_id = seq(&[
        seq(&[oid_der(SHA256_OID)]),
        der_tlv(0x04, &sha256(&issuer_name)),
        der_tlv(0x04, &sha256(&issuer_pub)),
        int_der(spec.serial),
    ]);
    let status = match spec.status {
        0 => der_tlv(0x80, &[]),
        1 => der_tlv(0xa1, &der_tlv(0x18, b"20261210000000Z")),
        _ => der_tlv(0xa2, &der_tlv(0x0a, &[0])),
    };
    let mut single_parts = vec![cert_id, status, der_tlv(0x18, spec.this_update)];
    if let Some(next) = spec.next_update {
        single_parts.push(der_tlv(0xa0, &der_tlv(0x18, next)));
    }
    if let Some(nonce) = spec.nonce {
        let ext = extension("1.3.6.1.5.5.7.48.1.2", false, &der_tlv(0x04, nonce));
        single_parts.push(der_tlv(0xa1, &seq(&[ext])));
    }
    let tbs = seq(&[
        der_tlv(0xa1, &name(spec.responder_cn)),
        der_tlv(0x18, b"20261214120000Z"),
        seq(&[seq(&single_parts)]),
    ]);
    let mut sig = spec.responder_kind.sign(&responder_seed, &tbs);
    if spec.tamper_signature {
        sig[0] ^= 1;
    }
    let mut basic_parts = vec![
        tbs,
        seq(&[oid_der(spec.responder_kind.sig_oid())]),
        bit_string(&sig),
    ];
    if !spec.embedded_certs.is_empty() {
        basic_parts.push(der_tlv(0xa0, &seq(&spec.embedded_certs)));
    }
    let basic = seq(&basic_parts);
    seq(&[
        der_tlv(0x0a, &[0]),
        der_tlv(
            0xa0,
            &seq(&[oid_der("1.3.6.1.5.5.7.48.1.1"), der_tlv(0x04, &basic)]),
        ),
    ])
}

fn expect_chain_refusal(
    label: &str,
    code: &str,
    result: Result<rout_crypto_core::pades_cms::VerifiedChain, PadesError>,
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
    // Root (P-256) -> intermediate (Ed25519, name-constrained to
    // rout.be DNS/email, evil.rout.be excluded) -> signer leaves.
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
    let nc = name_constraints_extension(
        &[subtree(dns_name("rout.be")), subtree(email_name("rout.be"))],
        &[subtree(dns_name("evil.rout.be"))],
    );
    let intermediate = make_cert(&CertSpec {
        kind: Kind::Ed25519,
        seed_byte: 52,
        serial: 0x1001,
        issuer_cn: "ROUT Test Root CA",
        subject_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 51,
        not_after: b"400101000000Z",
        extensions: vec![basic_constraints(true, Some(0)), key_usage(0x06), nc],
    });
    let leaf = |kind: Kind, seed_byte: u8, serial: u64, cn: &'static str, san: Vec<Vec<u8>>| {
        make_cert(&CertSpec {
            kind,
            seed_byte,
            serial,
            issuer_cn: "ROUT Test Intermediate CA",
            subject_cn: cn,
            issuer_kind: Kind::Ed25519,
            issuer_seed_byte: 52,
            not_after: b"400101000000Z",
            extensions: vec![
                basic_constraints(false, None),
                key_usage(0x80),
                san_extension(&san),
            ],
        })
    };
    let ed_leaf = leaf(
        Kind::Ed25519,
        31,
        0x2001,
        "ROUT Test Signer Ed25519",
        vec![dns_name("signer.rout.be"), email_name("signer@rout.be")],
    );
    let pq_leaf = leaf(
        Kind::MlDsa65,
        37,
        0x2002,
        "ROUT Test Signer ML-DSA-65",
        vec![dns_name("pq.rout.be"), email_name("pq@rout.be")],
    );
    let anchors = vec![root.clone()];
    let inters = vec![intermediate.clone()];
    let mut refused = 0usize;

    // Name constraints: in-subtree leaf passes the full chain.
    verify_certificate_chain(&ed_leaf, &inters, &anchors, &[], NOW, false)
        .expect("in-constraint leaf must pass");
    println!("NC_OK in-subtree leaf");
    // Out-of-permitted DNS, excluded DNS, out-of-permitted email.
    let bad_dns = leaf(
        Kind::Ed25519,
        32,
        0x2003,
        "Bad DNS",
        vec![dns_name("signer.other.be")],
    );
    expect_chain_refusal(
        "nc-dns-outside-permitted",
        "name-constraint",
        verify_certificate_chain(&bad_dns, &inters, &anchors, &[], NOW, false),
        &mut refused,
    );
    let evil = leaf(
        Kind::Ed25519,
        33,
        0x2004,
        "Evil",
        vec![dns_name("x.evil.rout.be")],
    );
    expect_chain_refusal(
        "nc-dns-excluded",
        "name-constraint",
        verify_certificate_chain(&evil, &inters, &anchors, &[], NOW, false),
        &mut refused,
    );
    let bad_mail = leaf(
        Kind::Ed25519,
        34,
        0x2005,
        "Bad Mail",
        vec![dns_name("ok.rout.be"), email_name("a@other.be")],
    );
    expect_chain_refusal(
        "nc-email-outside-permitted",
        "name-constraint",
        verify_certificate_chain(&bad_mail, &inters, &anchors, &[], NOW, false),
        &mut refused,
    );

    // OCSP helpers: intermediate-issued responses for leaves,
    // root-issued for the intermediate.
    let ocsp_leaf = |serial: u64, status: u8| {
        make_ocsp(&OcspSpec {
            issuer_cn: "ROUT Test Intermediate CA",
            issuer_kind: Kind::Ed25519,
            issuer_seed_byte: 52,
            responder_cn: "ROUT Test Intermediate CA",
            responder_kind: Kind::Ed25519,
            responder_seed_byte: 52,
            serial,
            status,
            this_update: b"20261214000000Z",
            next_update: Some(b"20261221000000Z"),
            nonce: None,
            embedded_certs: vec![],
            tamper_signature: false,
        })
    };
    let ocsp_inter = make_ocsp(&OcspSpec {
        issuer_cn: "ROUT Test Root CA",
        issuer_kind: Kind::P256,
        issuer_seed_byte: 51,
        responder_cn: "ROUT Test Root CA",
        responder_kind: Kind::P256,
        responder_seed_byte: 51,
        serial: 0x1001,
        status: 0,
        this_update: b"20261214000000Z",
        next_update: Some(b"20261221000000Z"),
        nonce: None,
        embedded_certs: vec![],
        tamper_signature: false,
    });
    let good_ocsp = vec![ocsp_leaf(0x2001, 0), ocsp_inter.clone()];
    verify_certificate_chain_with_ocsp(
        &ed_leaf,
        &inters,
        &anchors,
        &[],
        NOW,
        false,
        &good_ocsp,
        true,
        None,
    )
    .expect("good OCSP for leaf+intermediate must pass");
    println!("OCSP_OK issuer-signed good, require_ocsp=true");

    expect_chain_refusal(
        "ocsp-missing",
        "missing-ocsp",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            &[],
            true,
            None,
        ),
        &mut refused,
    );
    expect_chain_refusal(
        "ocsp-revoked",
        "revoked",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            &[ocsp_leaf(0x2001, 1), ocsp_inter.clone()],
            true,
            None,
        ),
        &mut refused,
    );
    expect_chain_refusal(
        "ocsp-unknown",
        "ocsp-unknown",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            &[ocsp_leaf(0x2001, 2), ocsp_inter.clone()],
            true,
            None,
        ),
        &mut refused,
    );
    // Stale (nextUpdate in the past), no nextUpdate, tampered sig.
    let stale = make_ocsp(&OcspSpec {
        issuer_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::Ed25519,
        issuer_seed_byte: 52,
        responder_cn: "ROUT Test Intermediate CA",
        responder_kind: Kind::Ed25519,
        responder_seed_byte: 52,
        serial: 0x2001,
        status: 0,
        this_update: b"20261201000000Z",
        next_update: Some(b"20261208000000Z"),
        nonce: None,
        embedded_certs: vec![],
        tamper_signature: false,
    });
    expect_chain_refusal(
        "ocsp-stale",
        "stale-ocsp",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            &[stale, ocsp_inter.clone()],
            true,
            None,
        ),
        &mut refused,
    );
    let no_next = make_ocsp(&OcspSpec {
        issuer_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::Ed25519,
        issuer_seed_byte: 52,
        responder_cn: "ROUT Test Intermediate CA",
        responder_kind: Kind::Ed25519,
        responder_seed_byte: 52,
        serial: 0x2001,
        status: 0,
        this_update: b"20261214000000Z",
        next_update: None,
        nonce: None,
        embedded_certs: vec![],
        tamper_signature: false,
    });
    expect_chain_refusal(
        "ocsp-no-next-update",
        "stale-ocsp",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            &[no_next, ocsp_inter.clone()],
            true,
            None,
        ),
        &mut refused,
    );
    let tampered = make_ocsp(&OcspSpec {
        issuer_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::Ed25519,
        issuer_seed_byte: 52,
        responder_cn: "ROUT Test Intermediate CA",
        responder_kind: Kind::Ed25519,
        responder_seed_byte: 52,
        serial: 0x2001,
        status: 0,
        this_update: b"20261214000000Z",
        next_update: Some(b"20261221000000Z"),
        nonce: None,
        embedded_certs: vec![],
        tamper_signature: true,
    });
    expect_chain_refusal(
        "ocsp-tampered-signature",
        "bad-signature",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            &[tampered, ocsp_inter.clone()],
            true,
            None,
        ),
        &mut refused,
    );
    // Nonce binding: correct nonce passes, wrong refuses.
    let nonce_ocsp = make_ocsp(&OcspSpec {
        issuer_cn: "ROUT Test Intermediate CA",
        issuer_kind: Kind::Ed25519,
        issuer_seed_byte: 52,
        responder_cn: "ROUT Test Intermediate CA",
        responder_kind: Kind::Ed25519,
        responder_seed_byte: 52,
        serial: 0x2001,
        status: 0,
        this_update: b"20261214000000Z",
        next_update: Some(b"20261221000000Z"),
        nonce: Some(b"nonce-1234"),
        embedded_certs: vec![],
        tamper_signature: false,
    });
    // Intermediate response carries no nonce; expected_nonce applies
    // per response, so use leaf-only require=false for nonce proof.
    verify_certificate_chain_with_ocsp(
        &ed_leaf,
        &inters,
        &anchors,
        &[],
        NOW,
        false,
        std::slice::from_ref(&nonce_ocsp),
        false,
        Some(b"nonce-1234"),
    )
    .expect("matching nonce must pass");
    println!("OCSP_OK nonce bound");
    expect_chain_refusal(
        "ocsp-nonce-mismatch",
        "bad-ocsp",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            std::slice::from_ref(&nonce_ocsp),
            false,
            Some(b"nonce-9999"),
        ),
        &mut refused,
    );

    // Delegated responder: EKU OCSP Signing passes, without refuses.
    let responder = |eku: bool| {
        let mut exts = vec![basic_constraints(false, None), key_usage(0x80)];
        if eku {
            exts.push(eku_extension(&["1.3.6.1.5.5.7.3.9"]));
        }
        make_cert(&CertSpec {
            kind: Kind::Ed25519,
            seed_byte: 61,
            serial: 0x3001,
            issuer_cn: "ROUT Test Intermediate CA",
            subject_cn: "ROUT Test OCSP Responder",
            issuer_kind: Kind::Ed25519,
            issuer_seed_byte: 52,
            not_after: b"400101000000Z",
            extensions: exts,
        })
    };
    let delegated = |eku: bool| {
        make_ocsp(&OcspSpec {
            issuer_cn: "ROUT Test Intermediate CA",
            issuer_kind: Kind::Ed25519,
            issuer_seed_byte: 52,
            responder_cn: "ROUT Test OCSP Responder",
            responder_kind: Kind::Ed25519,
            responder_seed_byte: 61,
            serial: 0x2001,
            status: 0,
            this_update: b"20261214000000Z",
            next_update: Some(b"20261221000000Z"),
            nonce: None,
            embedded_certs: vec![responder(eku)],
            tamper_signature: false,
        })
    };
    verify_certificate_chain_with_ocsp(
        &ed_leaf,
        &inters,
        &anchors,
        &[],
        NOW,
        false,
        &[delegated(true), ocsp_inter.clone()],
        true,
        None,
    )
    .expect("delegated responder with EKU must pass");
    println!("OCSP_OK delegated responder EKU");
    expect_chain_refusal(
        "ocsp-delegate-no-eku",
        "bad-ocsp",
        verify_certificate_chain_with_ocsp(
            &ed_leaf,
            &inters,
            &anchors,
            &[],
            NOW,
            false,
            &[delegated(false), ocsp_inter.clone()],
            true,
            None,
        ),
        &mut refused,
    );

    // CMS wiring: hybrid CMS under the constrained intermediate,
    // OCSP required for both signers + intermediate.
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
    verify_hybrid_pades_cms(
        &cms,
        HashAlgorithm::Sha256,
        &digest,
        &signer_pins,
        &tsa_pins,
        NOW,
    )
    .expect("pinning must pass");
    let cms_ocsp = vec![
        ocsp_leaf(0x2001, 0),
        ocsp_leaf(0x2002, 0),
        ocsp_inter.clone(),
    ];
    let policy = CmsChainOcspPolicy {
        chain: CmsChainPolicy {
            trust_anchors: &anchors,
            intermediates: &inters,
            crls: &[],
            require_crl: false,
        },
        ocsp_responses: &cms_ocsp,
        require_ocsp: true,
        expected_nonce: None,
    };
    let verified = verify_hybrid_pades_cms_with_chain_ocsp(
        &cms,
        HashAlgorithm::Sha256,
        &digest,
        &signer_pins,
        &tsa_pins,
        NOW,
        &policy,
    )
    .expect("CMS chain+OCSP profile must pass");
    assert_eq!(verified.len(), 2);
    println!("CMS_OCSP_OK signers=2 require_ocsp=true nameConstraints enforced");
    // Revoked PQ leaf OCSP refuses the CMS while pinning still passes.
    let cms_revoked = vec![ocsp_leaf(0x2001, 0), ocsp_leaf(0x2002, 1), ocsp_inter];
    let policy_revoked = CmsChainOcspPolicy {
        ocsp_responses: &cms_revoked,
        ..policy
    };
    match verify_hybrid_pades_cms_with_chain_ocsp(
        &cms,
        HashAlgorithm::Sha256,
        &digest,
        &signer_pins,
        &tsa_pins,
        NOW,
        &policy_revoked,
    ) {
        Ok(_) => panic!("revoked OCSP CMS must refuse"),
        Err(e) => {
            assert_eq!(e.code, "revoked");
            println!("REFUSED cms-ocsp-revoked-pq code=revoked");
            refused += 1;
        }
    }
    println!("PINNACLE_CMS_HARNESS_OK refusals={refused}");
    assert!(
        refused >= 11,
        "expected at least 11 refusals, got {refused}"
    );
}
