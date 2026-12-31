//! Synthetic-chain tests. Keys/certs/reports are generated here with a
//! test-only DER encoder; nothing here is AMD hardware evidence.
#![forbid(unsafe_code)]

use p384::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use rout_sev_snp_verifier::{report_data_binding, verify, Error, Policy, Tcb};
use sha2::{Digest, Sha256};

// ------------------------------------------------------------ DER enc ----
fn len(out: &mut Vec<u8>, n: usize) {
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
}
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    len(&mut o, content.len());
    o.extend(content);
    o
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}
fn integer(v: u8) -> Vec<u8> {
    if v & 0x80 != 0 {
        tlv(0x02, &[0, v])
    } else {
        tlv(0x02, &[v])
    }
}
fn name(cn: &str) -> Vec<u8> {
    // Name ::= SEQ { SET { SEQ { OID cn, UTF8String } } }
    seq(&[tlv(
        0x31,
        &seq(&[oid(&[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]),
    )])
}
fn alg_ecdsa_sha384() -> Vec<u8> {
    seq(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03])])
}
fn spki(key: &VerifyingKey) -> Vec<u8> {
    let point = key.to_encoded_point(false);
    seq(&[
        seq(&[
            oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]),
        ]),
        tlv(0x03, &[&[0u8], point.as_bytes()].concat()),
    ])
}

struct CertSpec<'a> {
    subject_cn: &'a str,
    issuer_cn: &'a str,
    subject_key: &'a SigningKey,
    issuer_key: &'a SigningKey,
    ca: bool,
    key_usage: u8,
    amd_tcb: Option<[u8; 4]>, // bl, tee, snp, ucode
    not_before: &'a str,
    not_after: &'a str,
}

fn make_cert(spec: &CertSpec) -> Vec<u8> {
    let mut exts = vec![
        seq(&[
            oid(&[0x55, 0x1d, 0x13]),
            tlv(
                0x04,
                &seq(&[if spec.ca {
                    tlv(0x01, &[0xff])
                } else {
                    Vec::new()
                }]),
            ),
        ]),
        seq(&[
            oid(&[0x55, 0x1d, 0x0f]),
            tlv(0x04, &tlv(0x03, &[0, spec.key_usage])),
        ]),
    ];
    if let Some(tcb) = spec.amd_tcb {
        for (i, svn) in tcb.iter().enumerate() {
            let mut o = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0xa2, 0x7c, 0x01, 0x03];
            o.push((i + 1) as u8);
            exts.push(seq(&[oid(&o), tlv(0x04, &integer(*svn))]));
        }
    }
    let tbs = seq(&[
        tlv(0xa0, &integer(2)),
        integer(1),
        alg_ecdsa_sha384(),
        name(spec.issuer_cn),
        seq(&[
            tlv(0x18, spec.not_before.as_bytes()),
            tlv(0x18, spec.not_after.as_bytes()),
        ]),
        name(spec.subject_cn),
        spki(spec.subject_key.verifying_key()),
        tlv(0xa3, &seq(&exts)),
    ]);
    let sig: Signature = spec.issuer_key.sign(&tbs);
    seq(&[
        tbs,
        alg_ecdsa_sha384(),
        tlv(0x03, &[&[0u8], sig.to_der().as_bytes()].concat()),
    ])
}

// ------------------------------------------------------------- fixture ----
fn key(seed: u8) -> SigningKey {
    let mut b = [seed; 48];
    b[0] = 0x01; // keep scalar well below the group order
    SigningKey::from_slice(&b).unwrap()
}

const TCB: [u8; 4] = [3, 0, 8, 0x55]; // bl, tee, snp, ucode (synthetic)
const MEASUREMENT: [u8; 48] = [0x42; 48];
const ROOT: [u8; 32] = [0x24; 32];
const NONCE: [u8; 32] = [0x99; 32];
const CHIP: [u8; 64] = [0x77; 64];
const NOW: i64 = 1_800_000_000; // 2027-01-15, inside fixture validity

struct Fixture {
    ark: Vec<u8>,
    ask: Vec<u8>,
    vcek: Vec<u8>,
    report: Vec<u8>,
    policy: Policy,
    vcek_key: SigningKey,
}

fn tcb_u64(bl: u8, tee: u8, snp: u8, ucode: u8) -> u64 {
    u64::from_le_bytes([bl, tee, 0, 0, 0, 0, snp, ucode])
}

fn make_report(vcek_key: &SigningKey, mutate: impl Fn(&mut [u8; 1184])) -> Vec<u8> {
    let mut r = [0u8; 1184];
    r[0x00..0x04].copy_from_slice(&2u32.to_le_bytes()); // version
    r[0x04..0x08].copy_from_slice(&1u32.to_le_bytes()); // guest_svn
    r[0x08..0x10].copy_from_slice(&0x0000_0300u64.to_le_bytes()); // policy: ABI 3.0, no debug/SMT
    r[0x34..0x38].copy_from_slice(&1u32.to_le_bytes()); // sig_algo
    let t = tcb_u64(TCB[0], TCB[1], TCB[2], TCB[3]);
    r[0x38..0x40].copy_from_slice(&t.to_le_bytes()); // current_tcb
    r[0x50..0x90].copy_from_slice(&report_data_binding(&ROOT, &NONCE));
    r[0x90..0xc0].copy_from_slice(&MEASUREMENT);
    r[0x180..0x188].copy_from_slice(&t.to_le_bytes()); // reported_tcb
    r[0x1a0..0x1e0].copy_from_slice(&CHIP);
    r[0x1e0..0x1e8].copy_from_slice(&t.to_le_bytes()); // committed_tcb
    r[0x1f0..0x1f8].copy_from_slice(&t.to_le_bytes()); // launch_tcb
    mutate(&mut r);
    let sig: Signature = vcek_key.sign(&r[..672]);
    let (rb, sb) = (sig.r().to_bytes(), sig.s().to_bytes());
    for i in 0..48 {
        r[672 + i] = rb[47 - i];
        r[672 + 72 + i] = sb[47 - i];
    }
    r.to_vec()
}

fn fixture() -> Fixture {
    let (ark_k, ask_k, vcek_k) = (key(0x11), key(0x22), key(0x33));
    let (nb, na) = ("20260101000000Z", "20360101000000Z");
    let ark = make_cert(&CertSpec {
        subject_cn: "ARK",
        issuer_cn: "ARK",
        subject_key: &ark_k,
        issuer_key: &ark_k,
        ca: true,
        key_usage: 0x04,
        amd_tcb: None,
        not_before: nb,
        not_after: na,
    });
    let ask = make_cert(&CertSpec {
        subject_cn: "ASK",
        issuer_cn: "ARK",
        subject_key: &ask_k,
        issuer_key: &ark_k,
        ca: true,
        key_usage: 0x04,
        amd_tcb: None,
        not_before: nb,
        not_after: na,
    });
    let vcek = make_cert(&CertSpec {
        subject_cn: "VCEK",
        issuer_cn: "ASK",
        subject_key: &vcek_k,
        issuer_key: &ask_k,
        ca: false,
        key_usage: 0x80,
        amd_tcb: Some(TCB),
        not_before: nb,
        not_after: na,
    });
    let report = make_report(&vcek_k, |_| {});
    let policy = Policy {
        ark_spki_sha256: Sha256::digest(spki(ark_k.verifying_key())).into(),
        min_tcb: Tcb {
            boot_loader: 2,
            tee: 0,
            fmc: 0,
            snp: 8,
            microcode: 0x50,
        },
        expected_measurement: MEASUREMENT,
        dm_verity_root_hash: ROOT,
        binding_nonce: NONCE,
        expected_chip_id: Some(CHIP),
        now_unix: NOW,
        max_vmpl: 0,
        allow_smt: false,
    };
    Fixture {
        ark,
        ask,
        vcek,
        report,
        policy,
        vcek_key: vcek_k,
    }
}

fn check(f: &Fixture) -> Result<rout_sev_snp_verifier::Verified, Error> {
    verify(&f.ark, &f.ask, &f.vcek, &f.report, &f.policy)
}

// ---------------------------------------------------------------- tests ----
#[test]
fn positive_synthetic_chain_and_report() {
    let f = fixture();
    let v = check(&f).expect("synthetic chain must verify");
    assert_eq!(v.version, 2);
    assert_eq!(v.vmpl, 0);
    assert_eq!(v.reported_tcb.snp, TCB[2]);
    assert_eq!(v.measurement, MEASUREMENT);
    assert_eq!(v.chip_id, CHIP);
}

#[test]
fn attacker_self_signed_ark_rejected_by_pin() {
    // Same CNs, attacker keys, internally consistent chain + report.
    let mut f = fixture();
    let (ark_k, ask_k, vcek_k) = (key(0x44), key(0x55), key(0x66));
    let (nb, na) = ("20260101000000Z", "20360101000000Z");
    f.ark = make_cert(&CertSpec {
        subject_cn: "ARK",
        issuer_cn: "ARK",
        subject_key: &ark_k,
        issuer_key: &ark_k,
        ca: true,
        key_usage: 0x04,
        amd_tcb: None,
        not_before: nb,
        not_after: na,
    });
    f.ask = make_cert(&CertSpec {
        subject_cn: "ASK",
        issuer_cn: "ARK",
        subject_key: &ask_k,
        issuer_key: &ark_k,
        ca: true,
        key_usage: 0x04,
        amd_tcb: None,
        not_before: nb,
        not_after: na,
    });
    f.vcek = make_cert(&CertSpec {
        subject_cn: "VCEK",
        issuer_cn: "ASK",
        subject_key: &vcek_k,
        issuer_key: &ask_k,
        ca: false,
        key_usage: 0x80,
        amd_tcb: Some(TCB),
        not_before: nb,
        not_after: na,
    });
    f.report = make_report(&vcek_k, |_| {});
    assert_eq!(check(&f), Err(Error::ArkPin));
}

#[test]
fn tampered_report_and_signature_rejected() {
    let mut f = fixture();
    f.report[0x10] ^= 1; // family_id, signed region
    assert_eq!(check(&f), Err(Error::ReportSignature));

    let mut f = fixture();
    f.report[672] ^= 1; // signature r
    assert_eq!(check(&f), Err(Error::ReportSignature));

    let mut f = fixture();
    f.report.truncate(1183);
    assert_eq!(check(&f), Err(Error::ReportLen));
}

#[test]
fn every_single_byte_report_mutation_rejected() {
    let f = fixture();
    for i in 0..f.report.len() {
        let mut m = f.report.clone();
        m[i] ^= 0x01;
        assert!(
            verify(&f.ark, &f.ask, &f.vcek, &m, &f.policy).is_err(),
            "mutation at byte {i} accepted"
        );
    }
}

#[test]
fn cert_mutations_never_accepted_and_never_panic() {
    let f = fixture();
    for (which, cert) in [(0, &f.ark), (1, &f.ask), (2, &f.vcek)] {
        for i in (0..cert.len()).step_by(3) {
            let mut m = cert.clone();
            m[i] ^= 0x40;
            let (a, b, c) = match which {
                0 => (&m, &f.ask, &f.vcek),
                1 => (&f.ark, &m, &f.vcek),
                _ => (&f.ark, &f.ask, &m),
            };
            assert!(
                verify(a, b, c, &f.report, &f.policy).is_err(),
                "cert {which} byte {i}"
            );
        }
        // Truncations and trailing garbage.
        assert!(verify(
            &cert[..cert.len() - 1],
            &f.ask,
            &f.vcek,
            &f.report,
            &f.policy
        )
        .is_err());
        let mut t = cert.clone();
        t.push(0);
        assert!(verify(&t, &f.ask, &f.vcek, &f.report, &f.policy).is_err());
    }
}

#[test]
fn policy_gates_fire_even_with_valid_signature() {
    // Each report below is correctly signed by the VCEK; only the named
    // policy gate may reject it.
    let f = fixture();
    let cases: Vec<(Vec<u8>, Error)> = vec![
        (
            make_report(&f.vcek_key, |r| {
                let p = u64::from_le_bytes(r[0x08..0x10].try_into().unwrap()) | (1 << 19);
                r[0x08..0x10].copy_from_slice(&p.to_le_bytes());
            }),
            Error::GuestPolicy, // debug
        ),
        (
            make_report(&f.vcek_key, |r| {
                let p = u64::from_le_bytes(r[0x08..0x10].try_into().unwrap()) | (1 << 16);
                r[0x08..0x10].copy_from_slice(&p.to_le_bytes());
            }),
            Error::GuestPolicy, // SMT
        ),
        (make_report(&f.vcek_key, |r| r[0x30] = 1), Error::Vmpl),
        (
            make_report(&f.vcek_key, |r| r[0x34] = 2),
            Error::ReportVersion, // sig_algo
        ),
        (
            make_report(&f.vcek_key, |r| r[0x90] ^= 1),
            Error::Measurement,
        ),
        (
            make_report(&f.vcek_key, |r| {
                r[0x50..0x90].copy_from_slice(&report_data_binding(&[0x25; 32], &NONCE))
            }),
            Error::DmVerityBinding, // other dm-verity root
        ),
        (
            make_report(&f.vcek_key, |r| {
                r[0x50..0x90].copy_from_slice(&report_data_binding(&ROOT, &[0x98; 32]))
            }),
            Error::DmVerityBinding, // replayed nonce
        ),
        (make_report(&f.vcek_key, |r| r[0x1a0] ^= 1), Error::ChipId),
        (make_report(&f.vcek_key, |r| r[0x200] = 1), Error::Reserved),
        (
            make_report(&f.vcek_key, |r| {
                // committed TCB microcode below floor
                let t = tcb_u64(TCB[0], TCB[1], TCB[2], 0x10);
                r[0x1e0..0x1e8].copy_from_slice(&t.to_le_bytes());
            }),
            Error::TcbFloor,
        ),
        (
            make_report(&f.vcek_key, |r| {
                // reported TCB no longer equals VCEK extensions
                let t = tcb_u64(TCB[0] + 1, TCB[1], TCB[2], TCB[3]);
                r[0x180..0x188].copy_from_slice(&t.to_le_bytes());
            }),
            Error::VcekTcb,
        ),
    ];
    for (report, want) in cases {
        assert_eq!(
            verify(&f.ark, &f.ask, &f.vcek, &report, &f.policy),
            Err(want)
        );
    }
}

#[test]
fn wrong_policy_values_rejected() {
    let mut f = fixture();
    f.policy.dm_verity_root_hash = [0x25; 32];
    assert_eq!(check(&f), Err(Error::DmVerityBinding));

    let mut f = fixture();
    f.policy.expected_measurement = [0x43; 48];
    assert_eq!(check(&f), Err(Error::Measurement));

    let mut f = fixture();
    f.policy.min_tcb.microcode = 0x56;
    assert_eq!(check(&f), Err(Error::TcbFloor));

    let mut f = fixture();
    f.policy.now_unix = 2_200_000_000; // after fixture expiry (2036)
    assert_eq!(check(&f), Err(Error::Validity));
}

#[test]
fn chain_role_and_name_gates() {
    let f = fixture();
    let ask_k = key(0x22);
    let (nb, na) = ("20260101000000Z", "20360101000000Z");
    // VCEK that claims CA:TRUE.
    let vcek_ca = make_cert(&CertSpec {
        subject_cn: "VCEK",
        issuer_cn: "ASK",
        subject_key: &f.vcek_key,
        issuer_key: &ask_k,
        ca: true,
        key_usage: 0x80,
        amd_tcb: Some(TCB),
        not_before: nb,
        not_after: na,
    });
    assert_eq!(
        verify(&f.ark, &f.ask, &vcek_ca, &f.report, &f.policy),
        Err(Error::CaRole)
    );
    // VCEK issued by the wrong name (signed by ASK key, issuer CN differs).
    let vcek_name = make_cert(&CertSpec {
        subject_cn: "VCEK",
        issuer_cn: "ARK",
        subject_key: &f.vcek_key,
        issuer_key: &ask_k,
        ca: false,
        key_usage: 0x80,
        amd_tcb: Some(TCB),
        not_before: nb,
        not_after: na,
    });
    assert_eq!(
        verify(&f.ark, &f.ask, &vcek_name, &f.report, &f.policy),
        Err(Error::ChainName)
    );
    // VCEK TCB extensions below the reported TCB (downgrade attempt).
    let vcek_old = make_cert(&CertSpec {
        subject_cn: "VCEK",
        issuer_cn: "ASK",
        subject_key: &f.vcek_key,
        issuer_key: &ask_k,
        ca: false,
        key_usage: 0x80,
        amd_tcb: Some([TCB[0], TCB[1], TCB[2] - 1, TCB[3]]),
        not_before: nb,
        not_after: na,
    });
    assert_eq!(
        verify(&f.ark, &f.ask, &vcek_old, &f.report, &f.policy),
        Err(Error::VcekTcb)
    );
    // ASK/ VCEK swapped.
    assert!(verify(&f.ark, &f.vcek, &f.ask, &f.report, &f.policy).is_err());
}
