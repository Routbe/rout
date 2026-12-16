//! Semantic CMS/X.509 differential fuzz (Apex wave4): production
//! `pades_cms` verify paths (`parse_certificate`,
//! `verify_hybrid_pades_cms`, `verify_timestamp_token`,
//! `verify_cms_signature`) against an independently written DER
//! reference walk in this file.
//!
//! Input: 1 mode byte (mod 6) + DER. Modes 0/3/4 = certificate
//! (Ed25519/ML-DSA-65/P-256), 1 = hybrid CMS, 2/5 = RFC 3161
//! token (ML-DSA-65 / P-256 ECDSA TSA). Corpus seeds are generated
//! by `examples/apex_wave4_seedgen.rs` (fixed TEST keys) and reach
//! the verify `Ok` path; NOW/digests below match the generator.
//!
//! Trust pins are derived from the certificates embedded in the
//! input itself (reference-extracted, parsed by production
//! `parse_certificate` for the pin value only). That makes the
//! `Ok` path reachable under mutation; the invariants asserted on
//! `Ok` (both signer algorithms, digest/timestamp binding, field
//! equality with the reference) are the semantic claim. It is NOT
//! a claim that an attacker-supplied pin is trustworthy.
//!
//! Implications both ways: reference hard-reject (profile
//! structure: cert shape, detached-data encap, exactly two
//! signers/certs, TSTInfo encap, exactly one TSA signer) =>
//! production must reject. Production accept => every extracted
//! field equals the reference extraction. Production may reject
//! reference-accepted input (the `cms`/`x509-cert` crates are
//! stricter in places; stricter wins, documented in pades_cms).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::hash::sha256;
use rout_crypto_core::pades_cms::{
    oid, parse_certificate, verify_cms_signature, verify_hybrid_pades_cms, verify_timestamp_token,
};
use rout_crypto_core::pades_ers::HashAlgorithm;

const NOW: i64 = 1_797_249_600; // 2026-12-14T12:00:00Z (seedgen)

// ---------------------------------------------------------- reference DER

#[derive(Clone, Copy)]
struct Node {
    tag: u8,
    start: usize,
    header_len: usize,
    len: usize,
}

impl Node {
    fn content<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[self.start + self.header_len..self.start + self.header_len + self.len]
    }
    fn raw<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[self.start..self.start + self.header_len + self.len]
    }
    fn end(&self) -> usize {
        self.start + self.header_len + self.len
    }
}

/// Strict DER TLV: single-byte tag, definite minimal length.
fn read(bytes: &[u8], at: usize) -> Option<Node> {
    let tag = *bytes.get(at)?;
    if tag & 0x1f == 0x1f {
        return None; // high-tag-number form out of profile
    }
    let first_len = *bytes.get(at + 1)?;
    let (len, header_len) = if first_len < 0x80 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None; // indefinite / oversized length
        }
        let len_bytes = bytes.get(at + 2..at + 2 + n)?;
        if len_bytes[0] == 0 {
            return None; // non-minimal length
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | b as usize;
        }
        if len < 0x80 {
            return None; // long form for short length
        }
        (len, 2 + n)
    };
    if at + header_len + len > bytes.len() {
        return None;
    }
    Some(Node {
        tag,
        start: at,
        header_len,
        len,
    })
}

fn parse_exact(bytes: &[u8]) -> Option<Node> {
    let node = read(bytes, 0)?;
    if node.end() != bytes.len() {
        return None;
    }
    Some(node)
}

fn children(bytes: &[u8], node: &Node) -> Option<Vec<Node>> {
    let mut out = Vec::new();
    let mut at = node.start + node.header_len;
    while at < node.end() {
        let child = read(bytes, at)?;
        if child.end() > node.end() {
            return None;
        }
        at = child.end();
        out.push(child);
        if out.len() > 64 {
            return None;
        }
    }
    if at != node.end() {
        return None;
    }
    Some(out)
}

fn oid_string(bytes: &[u8], node: &Node) -> Option<String> {
    if node.tag != 0x06 {
        return None;
    }
    let c = node.content(bytes);
    if c.is_empty() || c[c.len() - 1] & 0x80 != 0 {
        return None;
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut x: u64 = 0;
    for &b in c {
        x = x.checked_shl(7)?.checked_add((b & 0x7f) as u64)?;
        if b & 0x80 == 0 {
            arcs.push(x);
            x = 0;
        }
    }
    let first = arcs.remove(0);
    let (a, b) = if first < 80 {
        (first / 40, first % 40)
    } else {
        (2, first - 80)
    };
    let mut out = format!("{a}.{b}");
    for arc in arcs {
        out.push_str(&format!(".{arc}"));
    }
    Some(out)
}

fn integer_u128(bytes: &[u8], node: &Node) -> Option<u128> {
    if node.tag != 0x02 {
        return None;
    }
    let c = node.content(bytes);
    if c.is_empty() || c.len() > 17 || (c.len() == 17 && c[0] != 0) || c[0] & 0x80 != 0 {
        return None;
    }
    let mut v: u128 = 0;
    for &b in c {
        v = (v << 8) | b as u128;
    }
    Some(v)
}

fn unix_from_civil(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days before month in a non-leap year + leap correction,
    // deliberately a different formulation than production's.
    const BEFORE: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let leap = |yy: i64| (yy % 4 == 0 && yy % 100 != 0) || yy % 400 == 0;
    let mut days = 0i64;
    if y >= 1970 {
        for yy in 1970..y {
            days += if leap(yy) { 366 } else { 365 };
        }
    } else {
        for yy in y..1970 {
            days -= if leap(yy) { 366 } else { 365 };
        }
    }
    days += BEFORE[(m - 1) as usize] + d - 1;
    if m > 2 && leap(y) {
        days += 1;
    }
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn parse_time(bytes: &[u8], node: &Node) -> Option<i64> {
    let text = core::str::from_utf8(node.content(bytes)).ok()?;
    let num = |s: &str| -> Option<i64> {
        if s.bytes().all(|b| b.is_ascii_digit()) && !s.is_empty() {
            s.parse().ok()
        } else {
            None
        }
    };
    match node.tag {
        0x17 => {
            if text.len() != 13 || !text.ends_with('Z') {
                return None;
            }
            let yy = num(&text[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            unix_from_civil(
                year,
                num(&text[2..4])?,
                num(&text[4..6])?,
                num(&text[6..8])?,
                num(&text[8..10])?,
                num(&text[10..12])?,
            )
        }
        0x18 => {
            let core = text.strip_suffix('Z')?;
            let core = core.split('.').next()?;
            if core.len() != 14 {
                return None;
            }
            unix_from_civil(
                num(&core[0..4])?,
                num(&core[4..6])?,
                num(&core[6..8])?,
                num(&core[8..10])?,
                num(&core[10..12])?,
                num(&core[12..14])?,
            )
        }
        _ => None,
    }
}

// ---------------------------------------------------------- cert reference

struct RefCert {
    serial: u128,
    issuer_raw: Vec<u8>,
    not_before: i64,
    not_after: i64,
    spki_raw: Vec<u8>,
    alg_oid: String,
    params_oid: Option<String>,
    public_key: Vec<u8>,
}

fn reference_cert(der: &[u8]) -> Option<RefCert> {
    let node = parse_exact(der)?;
    if node.tag != 0x30 {
        return None;
    }
    let parts = children(der, &node)?;
    if parts.len() != 3 || parts[0].tag != 0x30 {
        return None;
    }
    let fields = children(der, &parts[0])?;
    let i = if fields.first().map(|f| f.tag) == Some(0xa0) {
        1
    } else {
        0
    };
    if fields.len() < i + 6 {
        return None;
    }
    let serial = integer_u128(der, &fields[i])?;
    let validity = children(der, &fields[i + 3])?;
    if validity.len() != 2 {
        return None;
    }
    let spki = fields[i + 5];
    if spki.tag != 0x30 {
        return None;
    }
    let spki_parts = children(der, &spki)?;
    if spki_parts.len() != 2 || spki_parts[1].tag != 0x03 {
        return None;
    }
    let alg_parts = children(der, &spki_parts[0])?;
    if alg_parts.is_empty() || alg_parts.len() > 2 {
        return None;
    }
    let bit = spki_parts[1].content(der);
    if bit.is_empty() || bit[0] != 0 {
        return None;
    }
    Some(RefCert {
        serial,
        issuer_raw: fields[i + 2].raw(der).to_vec(),
        not_before: parse_time(der, &validity[0])?,
        not_after: parse_time(der, &validity[1])?,
        spki_raw: spki.raw(der).to_vec(),
        alg_oid: oid_string(der, &alg_parts[0])?,
        params_oid: if alg_parts.len() == 2 && alg_parts[1].tag == 0x06 {
            Some(oid_string(der, &alg_parts[1])?)
        } else {
            None
        },
        public_key: bit[1..].to_vec(),
    })
}

fn check_cert(der: &[u8]) {
    let reference = reference_cert(der);
    let prod = parse_certificate(der);
    match (&reference, &prod) {
        (None, Ok(_)) => panic!("reference hard-rejects cert, production accepts"),
        (Some(r), Ok(p)) => {
            assert_eq!(p.raw, der);
            assert_eq!(p.serial, r.serial);
            assert_eq!(p.issuer_raw, r.issuer_raw);
            assert_eq!(p.not_before, r.not_before);
            assert_eq!(p.not_after, r.not_after);
            assert_eq!(p.spki_raw, r.spki_raw);
            assert_eq!(p.spki_algorithm_oid, r.alg_oid);
            assert_eq!(p.spki_parameters_oid, r.params_oid);
            assert_eq!(p.public_key_bytes, r.public_key);
            assert_eq!(p.spki_sha256().len(), 64);
            // Semantic algorithm binding: unknown OID and
            // ML-DSA-with-parameters never verify, whatever the
            // signature bytes are.
            assert!(!verify_cms_signature(
                "1.2.3.4",
                false,
                HashAlgorithm::Sha256,
                b"msg",
                &[0u8; 64],
                p
            ));
            assert!(!verify_cms_signature(
                oid::ML_DSA_65,
                true,
                HashAlgorithm::Sha256,
                b"msg",
                &[0u8; 64],
                p
            ));
            if p.spki_algorithm_oid == oid::ML_DSA_65 {
                assert!(!verify_cms_signature(
                    oid::ED25519,
                    false,
                    HashAlgorithm::Sha256,
                    b"msg",
                    &[0u8; 64],
                    p
                ));
            }
            if p.spki_algorithm_oid == oid::ED25519 {
                assert!(!verify_cms_signature(
                    oid::ML_DSA_65,
                    false,
                    HashAlgorithm::Sha256,
                    b"msg",
                    &[0u8; 64],
                    p
                ));
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------- CMS reference

struct RefCms {
    encap_oid: String,
    econtent: Option<Vec<u8>>,
    cert_raws: Vec<Vec<u8>>,
    signer_count: usize,
    /// Cert raws embedded in signature-timestamp tokens nested in
    /// signer unsigned attributes (TSA pin derivation).
    nested_cert_raws: Vec<Vec<u8>>,
}

fn reference_cms(der: &[u8]) -> Option<RefCms> {
    let node = parse_exact(der)?;
    if node.tag != 0x30 {
        return None;
    }
    let ci = children(der, &node)?;
    if ci.len() != 2 || oid_string(der, &ci[0])? != oid::SIGNED_DATA || ci[1].tag != 0xa0 {
        return None;
    }
    let wrapper = children(der, &ci[1])?;
    if wrapper.len() != 1 || wrapper[0].tag != 0x30 {
        return None;
    }
    let sd = children(der, &wrapper[0])?;
    if sd.len() < 4 || sd[2].tag != 0x30 {
        return None;
    }
    let encap = children(der, &sd[2])?;
    if encap.is_empty() || encap.len() > 2 {
        return None;
    }
    let encap_oid = oid_string(der, &encap[0])?;
    let econtent = if encap.len() == 2 {
        if encap[1].tag != 0xa0 {
            return None;
        }
        let wrap = children(der, &encap[1])?;
        if wrap.len() != 1 || wrap[0].tag != 0x04 {
            return None;
        }
        Some(wrap[0].content(der).to_vec())
    } else {
        None
    };
    let mut cert_raws = Vec::new();
    let mut signer_nodes: Vec<Node> = Vec::new();
    for field in &sd[3..] {
        match field.tag {
            0xa0 => {
                for cert in children(der, field)? {
                    cert_raws.push(cert.raw(der).to_vec());
                }
            }
            0xa1 => {}
            0x31 => signer_nodes = children(der, field)?,
            _ => return None,
        }
    }
    // Nested timestamp-token certs: signer -> [1] unsignedAttrs ->
    // attribute SEQ { OID sig-ts, SET { token } } -> token CMS certs.
    let mut nested_cert_raws = Vec::new();
    for signer in &signer_nodes {
        let Ok(fields) = children(der, signer).ok_or(()) else {
            continue;
        };
        for field in &fields {
            if field.tag != 0xa1 {
                continue;
            }
            let Some(attrs) = children(der, field) else {
                continue;
            };
            for attr in &attrs {
                let Some(parts) = children(der, attr) else {
                    continue;
                };
                if parts.len() != 2
                    || oid_string(der, &parts[0]).as_deref() != Some(oid::SIGNATURE_TIMESTAMP)
                {
                    continue;
                }
                let Some(values) = children(der, &parts[1]) else {
                    continue;
                };
                for token in &values {
                    if let Some(token_cms) = reference_cms(token.raw(der)) {
                        nested_cert_raws.extend(token_cms.cert_raws);
                    }
                }
            }
        }
    }
    Some(RefCms {
        encap_oid,
        econtent,
        cert_raws,
        signer_count: signer_nodes.len(),
        nested_cert_raws,
    })
}

fn pins(cert_raws: &[Vec<u8>]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in cert_raws {
        if let Ok(cert) = parse_certificate(raw) {
            let pin = cert.spki_sha256();
            if !out.contains(&pin) {
                out.push(pin);
            }
        }
    }
    out
}

fn check_hybrid(der: &[u8]) {
    let reference = reference_cms(der);
    let (signer_pins, tsa_pins) = match &reference {
        Some(r) => (pins(&r.cert_raws), pins(&r.nested_cert_raws)),
        None => (Vec::new(), Vec::new()),
    };
    let digest = sha256(b"pdf byte range contents");
    let prod = verify_hybrid_pades_cms(
        der,
        HashAlgorithm::Sha256,
        &digest,
        &signer_pins,
        &tsa_pins,
        NOW,
    );
    match &reference {
        None => assert!(prod.is_err(), "reference hard-rejects CMS, hybrid accepts"),
        Some(r) => {
            let profile_ok = r.encap_oid == oid::DATA
                && r.econtent.is_none()
                && r.signer_count == 2
                && r.cert_raws.len() == 2;
            if !profile_ok {
                assert!(
                    prod.is_err(),
                    "hybrid profile violation accepted: encap={} econtent={} signers={} certs={}",
                    r.encap_oid,
                    r.econtent.is_some(),
                    r.signer_count,
                    r.cert_raws.len()
                );
            }
            if let Ok(signers) = &prod {
                assert!(profile_ok);
                assert_eq!(signers.len(), 2);
                assert!(signers.iter().any(|s| s.algorithm == "Ed25519"));
                assert!(signers.iter().any(|s| s.algorithm == "ML-DSA-65"));
                for signer in signers {
                    assert!(signer_pins.contains(&signer.spki_sha256));
                    assert!(signer.signature_timestamp.gen_time >= signer.signing_time);
                    assert!(tsa_pins.contains(&signer.signature_timestamp.tsa_spki_sha256));
                }
            }
        }
    }
}

fn check_timestamp(der: &[u8]) {
    let reference = reference_cms(der);
    let mut tsa_pins = match &reference {
        Some(r) => pins(&r.cert_raws),
        None => Vec::new(),
    };
    if tsa_pins.is_empty() {
        tsa_pins.push("00".repeat(32)); // avoid early bad-policy exit
    }
    let digest = sha256(b"whole pdf file bytes");
    let prod = verify_timestamp_token(
        der,
        HashAlgorithm::Sha256,
        &digest,
        &tsa_pins,
        NOW,
        300,
        None,
        None,
    );
    match &reference {
        None => assert!(prod.is_err(), "reference hard-rejects CMS, token accepts"),
        Some(r) => {
            let profile_ok =
                r.encap_oid == oid::TST_INFO && r.econtent.is_some() && r.signer_count == 1;
            if !profile_ok {
                assert!(prod.is_err(), "timestamp profile violation accepted");
            }
            if let Ok(ts) = &prod {
                assert!(profile_ok);
                assert_eq!(ts.digest, digest.to_vec());
                assert_eq!(ts.hash_algorithm, HashAlgorithm::Sha256);
                assert!(ts.gen_time <= NOW + 300);
                assert!(tsa_pins.contains(&ts.tsa_spki_sha256));
                // Field equality with reference TSTInfo extraction.
                let tst_der = r.econtent.as_ref().expect("profile_ok");
                let tst_node = parse_exact(tst_der).expect("TSTInfo parses");
                let tst = children(tst_der, &tst_node).expect("TSTInfo children");
                assert_eq!(integer_u128(tst_der, &tst[0]), Some(1));
                assert_eq!(
                    oid_string(tst_der, &tst[1]).as_deref(),
                    Some(ts.policy_oid.as_str())
                );
                assert_eq!(
                    format!("{:x}", integer_u128(tst_der, &tst[3]).expect("serial")),
                    ts.serial_hex
                );
                assert_eq!(parse_time(tst_der, &tst[4]), Some(ts.gen_time));
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 65_536 {
        return;
    }
    let (mode, der) = (data[0] % 6, &data[1..]);
    match mode {
        0 | 3 | 4 => check_cert(der),
        1 => check_hybrid(der),
        _ => check_timestamp(der),
    }
});
