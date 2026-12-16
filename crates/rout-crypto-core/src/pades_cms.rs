//! Hybrid PAdES-LTA CMS engine (feature `primitives`), consolidated
//! from `src/lib/sign/pades/hybrid-lta.ts` + `src/lib/evidence/rfc3161.ts`.
//!
//! Profile (ETSI EN 319 142-1 shape, ROUT strictness): one detached
//! CMS SignedData carrying exactly two SignerInfos — Ed25519 and
//! ML-DSA-65 — over the same PDF ByteRange digest, each with a
//! signature-time-stamp unsigned attribute (B-T), plus RFC 3161
//! document-timestamp verification (B-LTA archive stamp). Both
//! signatures are required; a classical-only CMS is a downgrade and
//! is refused, never negotiated down. Signer and TSA certificates
//! are pinned by SPKI SHA-256 fingerprint.
//!
//! Structure is validated twice: by the `cms`/`x509-cert` crates
//! (RFC 5652 / RFC 5280 types) and by this module's strict DER walk
//! over the raw bytes (signedAttrs must be DER-sorted and are
//! verified over their exact SET OF encoding — re-encoding parsed
//! attributes would be a different, weaker check).
//!
//! Signature algorithms in profile: Ed25519, ML-DSA-65 and P-256
//! ECDSA (TSA signers). RSA / P-384 / P-521 CMS signatures are
//! refused fail-closed (`bad-signature`): the consolidated core
//! carries no RSA verifier, and silently keeping a TS fallback for
//! them would defeat the consolidation. That is a profile decision
//! to revisit with a QTSP adapter, documented in the PR.
//!
//! Honest scope: cryptographic profile engine only — not a
//! PAdES/qualified signature service (QTSP adapter, DSS validation
//! data and PDF incremental-update plumbing are not claimed).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::hash::{hex_encode, sha256};
use crate::pades_ers::{
    der_children, der_parse, der_read, der_sort_set, der_tlv, DerNode, HashAlgorithm,
};
use crate::primitives::{
    ed25519_sign, ed25519_verify_strict, mldsa65_sign, mldsa65_verify, p256_verify_digest,
};

/// OID constants of the profile (mirror of TS `OID` in der.ts).
pub mod oid {
    /// id-data.
    pub const DATA: &str = "1.2.840.113549.1.7.1";
    /// id-signedData.
    pub const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
    /// contentType attribute.
    pub const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
    /// messageDigest attribute.
    pub const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
    /// signingTime attribute.
    pub const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
    /// signature-time-stamp token attribute.
    pub const SIGNATURE_TIMESTAMP: &str = "1.2.840.113549.1.9.16.2.14";
    /// id-ct-TSTInfo.
    pub const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
    /// Ed25519.
    pub const ED25519: &str = "1.3.101.112";
    /// ML-DSA-65 (RFC 9881, parameters MUST be absent).
    pub const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
    /// ecPublicKey.
    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    /// ecdsa-with-SHA256.
    pub const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
    /// ecdsa-with-SHA384.
    pub const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
    /// ecdsa-with-SHA512.
    pub const ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
    /// prime256v1.
    pub const P256: &str = "1.2.840.10045.3.1.7";
}

/// Evidence failure: stable code + message, mirroring TS
/// `EvidenceError` so callers/tests keep matching on both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PadesError {
    /// Stable machine code (`bad-cms`, `downgrade`, ...).
    pub code: &'static str,
    /// Human message (contains the TS keywords tests match on).
    pub message: String,
}

fn fail<T>(code: &'static str, message: impl Into<String>) -> Result<T, PadesError> {
    Err(PadesError {
        code,
        message: message.into(),
    })
}

// ------------------------------------------------------------------ DER helpers

fn content<'a>(bytes: &'a [u8], node: &DerNode) -> &'a [u8] {
    &bytes[node.start + node.header_len..node.start + node.header_len + node.len]
}

fn raw<'a>(bytes: &'a [u8], node: &DerNode) -> &'a [u8] {
    &bytes[node.start..node.start + node.header_len + node.len]
}

fn children(bytes: &[u8], node: &DerNode, code: &'static str) -> Result<Vec<DerNode>, PadesError> {
    der_children(bytes, node).map_err(|_| PadesError {
        code,
        message: "malformed DER structure".to_string(),
    })
}

fn expect_tag(node: &DerNode, tag: u8, code: &'static str, what: &str) -> Result<(), PadesError> {
    if node.tag != tag {
        return fail(
            code,
            format!("{what}: unexpected DER tag 0x{:02x}", node.tag),
        );
    }
    Ok(())
}

fn oid_string(bytes: &[u8], node: &DerNode) -> Result<String, PadesError> {
    if node.tag != 0x06 {
        return fail("bad-cms", "expected OID");
    }
    let c = content(bytes, node);
    if c.is_empty() {
        return fail("bad-cms", "empty OID");
    }
    let mut parts: Vec<u64> = Vec::new();
    let mut x: u64 = 0;
    for &b in c {
        x = x
            .checked_shl(7)
            .and_then(|v| v.checked_add((b & 0x7f) as u64))
            .ok_or(PadesError {
                code: "bad-cms",
                message: "OID arc overflow".to_string(),
            })?;
        if b & 0x80 == 0 {
            parts.push(x);
            x = 0;
        }
    }
    if c[c.len() - 1] & 0x80 != 0 {
        return fail("bad-cms", "truncated OID arc");
    }
    let first = parts.remove(0);
    let (a, b) = if first < 80 {
        (first / 40, first % 40)
    } else {
        (2, first - 80)
    };
    let mut out = format!("{a}.{b}");
    for part in parts {
        out.push_str(&format!(".{part}"));
    }
    Ok(out)
}

/// Non-negative INTEGER as u128 (serials/nonces in profile fit;
/// larger values are refused rather than truncated).
fn integer_u128(bytes: &[u8], node: &DerNode) -> Result<u128, PadesError> {
    if node.tag != 0x02 {
        return fail("bad-cms", "expected INTEGER");
    }
    let c = content(bytes, node);
    if c.is_empty() || c.len() > 17 || (c.len() == 17 && c[0] != 0) {
        return fail("bad-cms", "INTEGER out of profile range");
    }
    if c[0] & 0x80 != 0 {
        return fail("bad-cms", "negative INTEGER out of profile");
    }
    let mut v: u128 = 0;
    for &b in c {
        v = (v << 8) | b as u128;
    }
    Ok(v)
}

fn oid_der(dotted: &str) -> Vec<u8> {
    let parts: Vec<u64> = dotted
        .split('.')
        .map(|p| p.parse().expect("static OID"))
        .collect();
    let mut body = Vec::new();
    let mut arcs = alloc::vec![parts[0] * 40 + parts[1]];
    arcs.extend_from_slice(&parts[2..]);
    for arc in arcs {
        let mut stack = alloc::vec![(arc & 0x7f) as u8];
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

fn algorithm_identifier(oid_str: &str) -> Vec<u8> {
    seq(&[oid_der(oid_str)])
}

// ------------------------------------------------------------------ time

/// Days-from-civil (Howard Hinnant's algorithm) -> unix seconds.
fn unix_from_civil(y: i64, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || d == 0 || d > 31 || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh as i64 * 3600 + mm as i64 * 60 + ss as i64)
}

fn civil_from_unix(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

fn generalized_time_der(unix: i64) -> Vec<u8> {
    let (y, m, d, hh, mm, ss) = civil_from_unix(unix);
    der_tlv(
        0x18,
        format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z").as_bytes(),
    )
}

/// Parse UTCTime (0x17) / GeneralizedTime (0x18), UTC `Z` form only
/// (fractional seconds tolerated and truncated, offsets refused —
/// the profile's issuers emit Z; guessing offsets is how validity
/// windows get bypassed).
fn parse_time(bytes: &[u8], node: &DerNode) -> Result<i64, PadesError> {
    let text = core::str::from_utf8(content(bytes, node)).map_err(|_| PadesError {
        code: "bad-cert",
        message: "time is not ASCII".to_string(),
    })?;
    let digits = |s: &str| -> Result<i64, PadesError> {
        s.parse().map_err(|_| PadesError {
            code: "bad-cert",
            message: "malformed time".to_string(),
        })
    };
    match node.tag {
        0x17 => {
            // YYMMDDHHMMSSZ
            if text.len() != 13 || !text.ends_with('Z') {
                return fail("bad-cert", "UTCTime must be YYMMDDHHMMSSZ");
            }
            let yy = digits(&text[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            unix_from_civil(
                year,
                digits(&text[2..4])? as u32,
                digits(&text[4..6])? as u32,
                digits(&text[6..8])? as u32,
                digits(&text[8..10])? as u32,
                digits(&text[10..12])? as u32,
            )
            .ok_or(PadesError {
                code: "bad-cert",
                message: "invalid UTCTime".to_string(),
            })
        }
        0x18 => {
            // YYYYMMDDHHMMSS[.fff]Z
            let core = text.strip_suffix('Z').ok_or(PadesError {
                code: "bad-cert",
                message: "GeneralizedTime must be UTC Z".to_string(),
            })?;
            let core = core.split('.').next().unwrap_or(core);
            if core.len() != 14 {
                return fail("bad-cert", "GeneralizedTime must be YYYYMMDDHHMMSSZ");
            }
            unix_from_civil(
                digits(&core[0..4])?,
                digits(&core[4..6])? as u32,
                digits(&core[6..8])? as u32,
                digits(&core[8..10])? as u32,
                digits(&core[10..12])? as u32,
                digits(&core[12..14])? as u32,
            )
            .ok_or(PadesError {
                code: "bad-cert",
                message: "invalid GeneralizedTime".to_string(),
            })
        }
        _ => fail("bad-cert", "expected UTCTime/GeneralizedTime"),
    }
}

// ------------------------------------------------------------------ certificates

/// Parsed signer/TSA certificate (profile fields only).
#[derive(Debug, Clone)]
pub struct ParsedCertificate {
    /// Full DER.
    pub raw: Vec<u8>,
    /// Issuer Name DER (sid binding).
    pub issuer_raw: Vec<u8>,
    /// Serial number.
    pub serial: u128,
    /// Validity start (unix seconds).
    pub not_before: i64,
    /// Validity end (unix seconds).
    pub not_after: i64,
    /// SubjectPublicKeyInfo DER (pin input).
    pub spki_raw: Vec<u8>,
    /// SPKI algorithm OID.
    pub spki_algorithm_oid: String,
    /// SPKI parameters OID (curve), if present and an OID.
    pub spki_parameters_oid: Option<String>,
    /// Subject public key bytes (BIT STRING payload).
    pub public_key_bytes: Vec<u8>,
    /// Subject Name DER (chain building compares it byte-for-byte
    /// against the child certificate's issuer).
    pub subject_raw: Vec<u8>,
    /// TBSCertificate DER (the exact bytes the issuer signed).
    pub tbs_raw: Vec<u8>,
    /// Outer signatureAlgorithm OID.
    pub signature_algorithm_oid: String,
    /// Whether the outer signatureAlgorithm carries parameters.
    pub signature_has_parameters: bool,
    /// Signature BIT STRING payload.
    pub signature_bytes: Vec<u8>,
    /// basicConstraints cA, if the extension is present.
    pub is_ca: Option<bool>,
    /// basicConstraints pathLenConstraint, if present.
    pub path_len: Option<u128>,
    /// keyUsage BIT STRING payload bytes (after the unused-bits
    /// octet), if the extension is present.
    pub key_usage: Option<Vec<u8>>,
    /// Critical extension OIDs this profile does not evaluate.
    /// Chain verification refuses certificates carrying any.
    pub unknown_critical_extensions: Vec<String>,
    /// subjectAltName names (evaluated against nameConstraints).
    pub san_names: Vec<GeneralName>,
    /// nameConstraints, if present (critical or not, always
    /// evaluated; an ignored constraint is a bypass).
    pub name_constraints: Option<NameConstraints>,
    /// extKeyUsage OIDs, if present.
    pub ext_key_usage: Option<Vec<String>>,
    /// OCSP No Check extension present (delegated responders).
    pub ocsp_no_check: bool,
}

/// GeneralName forms this profile evaluates. Anything else is
/// `Other(tag)` and refuses whenever name constraints are active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeneralName {
    /// rfc822Name.
    Email(String),
    /// dNSName.
    Dns(String),
    /// directoryName (Name DER).
    DirectoryName(Vec<u8>),
    /// uniformResourceIdentifier.
    Uri(String),
    /// iPAddress bytes (4/16 in SAN, 8/32 in constraints).
    Ip(Vec<u8>),
    /// Unsupported form, by DER tag.
    Other(u8),
}

/// RFC 5280 nameConstraints subtrees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameConstraints {
    /// Permitted subtrees.
    pub permitted: Vec<GeneralName>,
    /// Excluded subtrees.
    pub excluded: Vec<GeneralName>,
}

impl ParsedCertificate {
    /// SPKI SHA-256 fingerprint, lowercase hex (pin form).
    pub fn spki_sha256(&self) -> String {
        hex_encode(&sha256(&self.spki_raw))
    }
}

/// Parse a certificate: `x509-cert` crate validates the RFC 5280
/// structure; the strict DER walk extracts exact raw slices
/// (issuer, SPKI) the pin/sid checks compare byte-for-byte.
pub fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate, PadesError> {
    use der::Decode;
    // Structural validation by the x509-cert crate. ML-DSA SPKIs are
    // generic AlgorithmIdentifiers there, so the hybrid profile
    // parses; anything it refuses, we refuse.
    let _cert = x509_cert::Certificate::from_der(der).map_err(|_| PadesError {
        code: "bad-cert",
        message: "certificate does not parse as X.509".to_string(),
    })?;
    let node = der_parse(der).map_err(|_| PadesError {
        code: "bad-cert",
        message: "certificate DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-cert", "certificate")?;
    let parts = children(der, &node, "bad-cert")?;
    if parts.len() != 3 {
        return fail(
            "bad-cert",
            "certificate must have tbs/signatureAlgorithm/signatureValue",
        );
    }
    expect_tag(&parts[0], 0x30, "bad-cert", "tbsCertificate")?;
    let fields = children(der, &parts[0], "bad-cert")?;
    let mut i = 0;
    if fields.first().map(|f| f.tag) == Some(0xa0) {
        i = 1; // version [0] EXPLICIT
    }
    if fields.len() < i + 6 {
        return fail("bad-cert", "tbsCertificate too short");
    }
    let serial = integer_u128(der, &fields[i])?;
    let issuer = fields[i + 2];
    let validity = children(der, &fields[i + 3], "bad-cert")?;
    if validity.len() != 2 {
        return fail("bad-cert", "validity must have notBefore/notAfter");
    }
    let spki = fields[i + 5];
    expect_tag(&spki, 0x30, "bad-cert", "subjectPublicKeyInfo")?;
    let spki_parts = children(der, &spki, "bad-cert")?;
    if spki_parts.len() != 2 {
        return fail("bad-cert", "malformed subjectPublicKeyInfo");
    }
    let (spki_algorithm_oid, spki_parameters_oid) = algorithm_oid(der, &spki_parts[0])?;
    expect_tag(&spki_parts[1], 0x03, "bad-cert", "subjectPublicKey")?;
    let bit_content = content(der, &spki_parts[1]);
    if bit_content.is_empty() || bit_content[0] != 0 {
        return fail("bad-cert", "subjectPublicKey must have zero unused bits");
    }
    // tbs signature algorithm must equal the outer one (RFC 5280
    // 4.1.1.2); a mismatch is a classic parser-differential vector.
    let (tbs_sig_oid, _) = algorithm_oid(der, &fields[i + 1])?;
    let (signature_algorithm_oid, _) = algorithm_oid(der, &parts[1])?;
    if tbs_sig_oid != signature_algorithm_oid {
        return fail(
            "bad-cert",
            "tbs signature algorithm differs from outer signatureAlgorithm",
        );
    }
    let signature_has_parameters = algorithm_has_parameters(der, &parts[1])?;
    expect_tag(&parts[2], 0x03, "bad-cert", "signatureValue")?;
    let sig_content = content(der, &parts[2]);
    if sig_content.is_empty() || sig_content[0] != 0 {
        return fail("bad-cert", "signatureValue must have zero unused bits");
    }
    // Optional [1]/[2] unique IDs, then [3] extensions. Anything
    // else after the SPKI is refused rather than skipped.
    let mut is_ca = None;
    let mut path_len = None;
    let mut key_usage = None;
    let mut unknown_critical_extensions = Vec::new();
    let mut san_names = Vec::new();
    let mut name_constraints = None;
    let mut ext_key_usage = None;
    let mut ocsp_no_check = false;
    let mut seen_extensions: Vec<String> = Vec::new();
    for field in &fields[i + 6..] {
        match field.tag {
            0x81 | 0x82 => {} // issuer/subject unique ID (implicit BIT STRING)
            0xa3 => {
                let wrap = children(der, field, "bad-cert")?;
                if wrap.len() != 1 {
                    return fail("bad-cert", "malformed extensions [3]");
                }
                expect_tag(&wrap[0], 0x30, "bad-cert", "extensions")?;
                for ext in children(der, &wrap[0], "bad-cert")? {
                    let (ext_oid, critical, value) = parse_extension(der, &ext)?;
                    if seen_extensions.contains(&ext_oid) {
                        return fail("bad-cert", "duplicate certificate extension");
                    }
                    seen_extensions.push(ext_oid.clone());
                    match ext_oid.as_str() {
                        // basicConstraints
                        "2.5.29.19" => {
                            let (ca, pl) = parse_basic_constraints(value)?;
                            is_ca = Some(ca);
                            path_len = pl;
                        }
                        // keyUsage: value is a BIT STRING.
                        "2.5.29.15" => {
                            let node = der_parse(value).map_err(|_| PadesError {
                                code: "bad-cert",
                                message: "keyUsage DER malformed".to_string(),
                            })?;
                            expect_tag(&node, 0x03, "bad-cert", "keyUsage")?;
                            let c = content(value, &node);
                            if c.is_empty() || c[0] > 7 {
                                return fail("bad-cert", "malformed keyUsage BIT STRING");
                            }
                            key_usage = Some(c[1..].to_vec());
                        }
                        // subjectAltName: parsed and evaluated
                        // against nameConstraints in chain verify.
                        "2.5.29.17" => {
                            san_names = parse_general_names(value)?;
                        }
                        // nameConstraints: parsed and enforced
                        // (pinnacle spoor1; previously refused as
                        // unknown-critical).
                        "2.5.29.30" => {
                            name_constraints = Some(parse_name_constraints(value)?);
                        }
                        // extKeyUsage: parsed (OCSP responder gate).
                        "2.5.29.37" => {
                            ext_key_usage = Some(parse_oid_sequence(value)?);
                        }
                        // OCSP No Check.
                        "1.3.6.1.5.5.7.48.1.5" => {
                            ocsp_no_check = true;
                        }
                        // Evaluated-or-benign profile extensions:
                        // subject/authority key identifier, CRL
                        // distribution points, authority info access,
                        // certificate policies.
                        "2.5.29.14" | "2.5.29.35" | "2.5.29.31" | "1.3.6.1.5.5.7.1.1"
                        | "2.5.29.32" => {}
                        _ => {
                            if critical {
                                unknown_critical_extensions.push(ext_oid);
                            }
                        }
                    }
                }
            }
            other => {
                return fail(
                    "bad-cert",
                    format!("unexpected tbsCertificate tag 0x{other:02x}"),
                );
            }
        }
    }
    Ok(ParsedCertificate {
        raw: der.to_vec(),
        issuer_raw: raw(der, &issuer).to_vec(),
        serial,
        not_before: parse_time(der, &validity[0])?,
        not_after: parse_time(der, &validity[1])?,
        spki_raw: raw(der, &spki).to_vec(),
        spki_algorithm_oid,
        spki_parameters_oid,
        public_key_bytes: bit_content[1..].to_vec(),
        subject_raw: raw(der, &fields[i + 4]).to_vec(),
        tbs_raw: raw(der, &parts[0]).to_vec(),
        signature_algorithm_oid,
        signature_has_parameters,
        signature_bytes: sig_content[1..].to_vec(),
        is_ca,
        path_len,
        key_usage,
        unknown_critical_extensions,
        san_names,
        name_constraints,
        ext_key_usage,
        ocsp_no_check,
    })
}

/// One X.509 extension: (oid, critical, extnValue OCTET STRING
/// payload). Duplicate handling is the caller's; malformed shapes
/// are refused.
fn parse_extension<'a>(
    bytes: &'a [u8],
    node: &DerNode,
) -> Result<(String, bool, &'a [u8]), PadesError> {
    expect_tag(node, 0x30, "bad-cert", "extension")?;
    let parts = children(bytes, node, "bad-cert")?;
    if parts.len() < 2 || parts.len() > 3 {
        return fail("bad-cert", "malformed extension");
    }
    let ext_oid = oid_string(bytes, &parts[0])?;
    let (critical, value_node) = if parts.len() == 3 {
        expect_tag(&parts[1], 0x01, "bad-cert", "extension critical")?;
        let c = content(bytes, &parts[1]);
        if c.len() != 1 {
            return fail("bad-cert", "malformed extension critical BOOLEAN");
        }
        (c[0] != 0, &parts[2])
    } else {
        (false, &parts[1])
    };
    expect_tag(value_node, 0x04, "bad-cert", "extnValue")?;
    Ok((ext_oid, critical, content(bytes, value_node)))
}

/// basicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER OPTIONAL } (extnValue payload).
fn parse_basic_constraints(value: &[u8]) -> Result<(bool, Option<u128>), PadesError> {
    let node = der_parse(value).map_err(|_| PadesError {
        code: "bad-cert",
        message: "basicConstraints DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-cert", "basicConstraints")?;
    let parts = children(value, &node, "bad-cert")?;
    let mut is_ca = false;
    let mut path_len = None;
    for part in &parts {
        match part.tag {
            0x01 => {
                let c = content(value, part);
                if c.len() != 1 {
                    return fail("bad-cert", "malformed basicConstraints cA");
                }
                is_ca = c[0] != 0;
            }
            0x02 => path_len = Some(integer_u128(value, part)?),
            other => {
                return fail(
                    "bad-cert",
                    format!("unexpected basicConstraints tag 0x{other:02x}"),
                );
            }
        }
    }
    if path_len.is_some() && !is_ca {
        return fail("bad-cert", "pathLenConstraint on non-CA certificate");
    }
    Ok((is_ca, path_len))
}

/// AlgorithmIdentifier -> (oid, parameters-oid if the parameters are
/// a bare OID, e.g. a named curve).
fn algorithm_oid(bytes: &[u8], node: &DerNode) -> Result<(String, Option<String>), PadesError> {
    expect_tag(node, 0x30, "bad-cms", "algorithmIdentifier")?;
    let parts = children(bytes, node, "bad-cms")?;
    if parts.is_empty() || parts.len() > 2 {
        return fail("bad-cms", "malformed algorithmIdentifier");
    }
    let oid_str = oid_string(bytes, &parts[0])?;
    let params = if parts.len() == 2 && parts[1].tag == 0x06 {
        Some(oid_string(bytes, &parts[1])?)
    } else {
        None
    };
    Ok((oid_str, params))
}

fn algorithm_has_parameters(bytes: &[u8], node: &DerNode) -> Result<bool, PadesError> {
    let parts = children(bytes, node, "bad-cms")?;
    Ok(parts.len() == 2)
}

// ------------------------------------------------------------------ CMS signature

/// Verify a CMS signature over `signed_bytes` (the SET OF encoding
/// of signedAttrs, or the eContent when unsigned-attrs-only).
/// In-profile algorithms only; anything else is `false`.
pub fn verify_cms_signature(
    signature_algorithm_oid: &str,
    signature_has_parameters: bool,
    digest_algorithm: HashAlgorithm,
    signed_bytes: &[u8],
    signature: &[u8],
    cert: &ParsedCertificate,
) -> bool {
    match signature_algorithm_oid {
        oid::ED25519 => {
            cert.spki_algorithm_oid == oid::ED25519
                && ed25519_verify_strict(&cert.public_key_bytes, signed_bytes, signature)
        }
        oid::ML_DSA_65 => {
            // RFC 9881: parameters absent.
            !signature_has_parameters
                && cert.spki_algorithm_oid == oid::ML_DSA_65
                && mldsa65_verify(&cert.public_key_bytes, signed_bytes, signature)
        }
        oid::ECDSA_SHA256 | oid::ECDSA_SHA384 | oid::ECDSA_SHA512 => {
            let expected = match signature_algorithm_oid {
                oid::ECDSA_SHA256 => HashAlgorithm::Sha256,
                oid::ECDSA_SHA384 => HashAlgorithm::Sha384,
                _ => HashAlgorithm::Sha512,
            };
            expected == digest_algorithm
                && cert.spki_algorithm_oid == oid::EC_PUBLIC_KEY
                && cert.spki_parameters_oid.as_deref() == Some(oid::P256)
                && p256_verify_digest(
                    &cert.public_key_bytes,
                    &digest_algorithm.digest(signed_bytes),
                    signature,
                )
        }
        _ => false,
    }
}

// ------------------------------------------------------------------ SignedData walk

struct SignedDataParts {
    encap_oid: String,
    econtent: Option<Vec<u8>>,
    certificates: Vec<ParsedCertificate>,
    signer_nodes: Vec<DerNode>,
}

/// Strict DER walk of a CMS ContentInfo/SignedData plus structural
/// validation by the `cms` crate. Returns owned certs + signer
/// node offsets into `der`.
fn parse_signed_data(der: &[u8], code: &'static str) -> Result<SignedDataParts, PadesError> {
    use der::Decode;
    // cms crate structural validation (RFC 5652 types). The DER walk
    // below is authoritative for raw slices; if the crate refuses a
    // structure the walk accepts, we refuse — stricter wins.
    let content_info = cms::content_info::ContentInfo::from_der(der).map_err(|_| PadesError {
        code,
        message: "CMS ContentInfo does not parse".to_string(),
    })?;
    if content_info.content_type.to_string() != oid::SIGNED_DATA {
        return fail(code, "not CMS SignedData");
    }
    let node = der_parse(der).map_err(|_| PadesError {
        code,
        message: "CMS DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, code, "ContentInfo")?;
    let ci = children(der, &node, code)?;
    if ci.len() != 2 || oid_string(der, &ci[0])? != oid::SIGNED_DATA {
        return fail(code, "not CMS SignedData");
    }
    expect_tag(&ci[1], 0xa0, code, "SignedData [0]")?;
    let wrapper = children(der, &ci[1], code)?;
    if wrapper.len() != 1 {
        return fail(code, "malformed SignedData wrapper");
    }
    expect_tag(&wrapper[0], 0x30, code, "SignedData")?;
    let signed_data = children(der, &wrapper[0], code)?;
    if signed_data.len() < 4 {
        return fail(code, "SignedData too short");
    }
    expect_tag(&signed_data[2], 0x30, code, "encapContentInfo")?;
    let encap = children(der, &signed_data[2], code)?;
    if encap.is_empty() || encap.len() > 2 {
        return fail(code, "malformed encapContentInfo");
    }
    let encap_oid = oid_string(der, &encap[0])?;
    let econtent = if encap.len() == 2 {
        expect_tag(&encap[1], 0xa0, code, "eContent [0]")?;
        let wrap = children(der, &encap[1], code)?;
        if wrap.len() != 1 {
            return fail(code, "malformed eContent");
        }
        expect_tag(&wrap[0], 0x04, code, "eContent octet string")?;
        Some(content(der, &wrap[0]).to_vec())
    } else {
        None
    };
    let mut certificates = Vec::new();
    let mut signer_nodes = Vec::new();
    for field in &signed_data[3..] {
        match field.tag {
            0xa0 => {
                for cert_node in children(der, field, code)? {
                    certificates.push(parse_certificate(raw(der, &cert_node))?);
                }
            }
            0xa1 => {
                // CRLs may be present; revocation is not evaluated
                // under SPKI pinning (mirror of TS).
                continue;
            }
            0x31 => signer_nodes = children(der, field, code)?,
            other => {
                return fail(code, format!("unexpected SignedData tag 0x{other:02x}"));
            }
        }
    }
    Ok(SignedDataParts {
        encap_oid,
        econtent,
        certificates,
        signer_nodes,
    })
}

struct SignerParts {
    version: u128,
    sid_issuer_raw: Option<Vec<u8>>,
    sid_serial: Option<u128>,
    digest_algorithm: Option<HashAlgorithm>,
    signed_attrs: Option<DerNode>,
    signature_algorithm_oid: String,
    signature_has_parameters: bool,
    signature: Vec<u8>,
    unsigned_attrs: Option<DerNode>,
}

fn parse_signer(der: &[u8], node: &DerNode, code: &'static str) -> Result<SignerParts, PadesError> {
    expect_tag(node, 0x30, code, "SignerInfo")?;
    let signer = children(der, node, code)?;
    if signer.len() < 5 {
        return fail(code, "SignerInfo too short");
    }
    let version = integer_u128(der, &signer[0])?;
    let (sid_issuer_raw, sid_serial) = if signer[1].tag == 0x30 {
        let sid = children(der, &signer[1], code)?;
        if sid.len() != 2 {
            return fail(code, "malformed issuerAndSerialNumber");
        }
        (
            Some(raw(der, &sid[0]).to_vec()),
            Some(integer_u128(der, &sid[1])?),
        )
    } else {
        (None, None)
    };
    let (digest_oid, _) = algorithm_oid(der, &signer[2])?;
    let digest_algorithm = HashAlgorithm::from_oid(&digest_oid);
    let mut index = 3;
    let signed_attrs = if signer.get(index).map(|n| n.tag) == Some(0xa0) {
        let attrs = signer[index];
        index += 1;
        Some(attrs)
    } else {
        None
    };
    if signer.len() < index + 2 {
        return fail(code, "SignerInfo too short");
    }
    let (signature_algorithm_oid, _) = algorithm_oid(der, &signer[index])?;
    let signature_has_parameters = algorithm_has_parameters(der, &signer[index])?;
    index += 1;
    expect_tag(&signer[index], 0x04, code, "signature")?;
    let signature = content(der, &signer[index]).to_vec();
    index += 1;
    let unsigned_attrs = if signer.get(index).map(|n| n.tag) == Some(0xa1) {
        Some(signer[index])
    } else if index < signer.len() {
        return fail(code, "unexpected SignerInfo field");
    } else {
        None
    };
    Ok(SignerParts {
        version,
        sid_issuer_raw,
        sid_serial,
        digest_algorithm,
        signed_attrs,
        signature_algorithm_oid,
        signature_has_parameters,
        signature,
        unsigned_attrs,
    })
}

struct AttrValue {
    oid: String,
    value: DerNode,
}

/// Attributes of a signed/unsigned attrs node; each must carry
/// exactly one value (profile rule). When `require_sorted`, the
/// DER SET OF ordering is enforced on the raw encodings.
fn parse_attrs(
    der: &[u8],
    node: &DerNode,
    code: &'static str,
    require_sorted: bool,
) -> Result<Vec<AttrValue>, PadesError> {
    let attr_nodes = children(der, node, code)?;
    if require_sorted {
        let raws: Vec<&[u8]> = attr_nodes.iter().map(|a| raw(der, a)).collect();
        for pair in raws.windows(2) {
            if pair[0] > pair[1] {
                return fail(code, "signedAttrs not DER-sorted");
            }
        }
    }
    let mut out = Vec::new();
    for attr in &attr_nodes {
        expect_tag(attr, 0x30, code, "attribute")?;
        let parts = children(der, attr, code)?;
        if parts.len() != 2 {
            return fail(code, "malformed attribute");
        }
        let attr_oid = oid_string(der, &parts[0])?;
        expect_tag(&parts[1], 0x31, code, "attribute values")?;
        let values = children(der, &parts[1], code)?;
        if values.len() != 1 {
            return fail(code, "signed attribute must have one value");
        }
        out.push(AttrValue {
            oid: attr_oid,
            value: values[0],
        });
    }
    Ok(out)
}

// ------------------------------------------------------------------ RFC 3161

/// Verified RFC 3161 timestamp token.
#[derive(Debug, Clone)]
pub struct VerifiedTimestamp {
    /// genTime (unix seconds).
    pub gen_time: i64,
    /// Serial number, hex.
    pub serial_hex: String,
    /// Policy OID.
    pub policy_oid: String,
    /// Nonce, decimal string (bigint-safe), if present.
    pub nonce: Option<String>,
    /// Imprint hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Imprint digest.
    pub digest: Vec<u8>,
    /// Pinned TSA SPKI fingerprint (hex).
    pub tsa_spki_sha256: String,
    /// TSA signature algorithm OID.
    pub signature_algorithm_oid: String,
}

/// Verify a TimeStampToken (CMS ContentInfo). Mirror of TS
/// `verifyTimeStampToken` for in-profile signature algorithms.
#[allow(clippy::too_many_arguments)]
pub fn verify_timestamp_token(
    token_der: &[u8],
    expected_hash: HashAlgorithm,
    expected_digest: &[u8],
    trusted_tsa_spki_sha256: &[String],
    now_unix: i64,
    max_future_seconds: i64,
    policy_oid: Option<&str>,
    expected_nonce: Option<u128>,
) -> Result<VerifiedTimestamp, PadesError> {
    if trusted_tsa_spki_sha256.is_empty() {
        return fail("bad-policy", "at least one pinned TSA SPKI is required");
    }
    if expected_digest.len() != expected_hash.byte_len() {
        return fail("bad-imprint", "expected digest length mismatch");
    }
    let trusted: Vec<String> = trusted_tsa_spki_sha256
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let parts = parse_signed_data(token_der, "bad-token")?;
    if parts.encap_oid != oid::TST_INFO {
        return fail("bad-token", "encapsulated content is not TSTInfo");
    }
    let tst_info_der = parts.econtent.ok_or(PadesError {
        code: "bad-token",
        message: "missing TSTInfo eContent".to_string(),
    })?;
    if parts.signer_nodes.len() != 1 {
        return fail("bad-token", "exactly one TSA signer is required");
    }
    // TSTInfo ::= SEQUENCE { version, policy, messageImprint,
    //   serialNumber, genTime, accuracy?, ordering?, nonce?,
    //   tsa [0]?, extensions [1]? }
    let tst_node = der_parse(&tst_info_der).map_err(|_| PadesError {
        code: "bad-token",
        message: "TSTInfo DER malformed".to_string(),
    })?;
    expect_tag(&tst_node, 0x30, "bad-token", "TSTInfo")?;
    let tst = children(&tst_info_der, &tst_node, "bad-token")?;
    if tst.len() < 5 {
        return fail("bad-token", "TSTInfo too short");
    }
    if integer_u128(&tst_info_der, &tst[0])? != 1 {
        return fail("bad-token", "TSTInfo version must be 1");
    }
    let policy = oid_string(&tst_info_der, &tst[1])?;
    if let Some(expected) = policy_oid {
        if policy != expected {
            return fail("bad-policy", "TSA policy OID mismatch");
        }
    }
    expect_tag(&tst[2], 0x30, "bad-token", "messageImprint")?;
    let imprint = children(&tst_info_der, &tst[2], "bad-token")?;
    if imprint.len() != 2 {
        return fail("bad-token", "malformed messageImprint");
    }
    let (imprint_oid, _) = algorithm_oid(&tst_info_der, &imprint[0])?;
    let imprint_hash = HashAlgorithm::from_oid(&imprint_oid).ok_or(PadesError {
        code: "bad-imprint",
        message: format!("unsupported imprint hash {imprint_oid}"),
    })?;
    expect_tag(&imprint[1], 0x04, "bad-token", "hashedMessage")?;
    let imprint_digest = content(&tst_info_der, &imprint[1]).to_vec();
    if imprint_hash != expected_hash || !crate::ct_eq(&imprint_digest, expected_digest) {
        return fail(
            "bad-imprint",
            "message imprint does not match the expected digest",
        );
    }
    let serial = integer_u128(&tst_info_der, &tst[3])?;
    let gen_time = parse_time(&tst_info_der, &tst[4])?;
    let mut nonce: Option<u128> = None;
    for field in &tst[5..] {
        match field.tag {
            0x02 => nonce = Some(integer_u128(&tst_info_der, field)?),
            0x30 | 0x01 | 0xa0 | 0xa1 => continue,
            other => {
                return fail(
                    "bad-token",
                    format!("unexpected TSTInfo field tag 0x{other:02x}"),
                );
            }
        }
    }
    if let Some(expected) = expected_nonce {
        if nonce != Some(expected) {
            return fail("bad-nonce", "timestamp nonce does not match the request");
        }
    }
    if gen_time > now_unix + max_future_seconds {
        return fail("bad-time", "genTime is in the future");
    }

    let signer = parse_signer(token_der, &parts.signer_nodes[0], "bad-token")?;
    let cms_digest = signer.digest_algorithm.ok_or(PadesError {
        code: "bad-token",
        message: "unsupported CMS digest".to_string(),
    })?;
    let signed_bytes: Vec<u8> = if let Some(attrs_node) = signer.signed_attrs {
        let attrs = parse_attrs(token_der, &attrs_node, "bad-token", true)?;
        let mut saw_content_type = false;
        let mut saw_message_digest = false;
        for attr in &attrs {
            match attr.oid.as_str() {
                oid::CONTENT_TYPE => {
                    saw_content_type = oid_string(token_der, &attr.value)? == oid::TST_INFO;
                }
                oid::MESSAGE_DIGEST => {
                    expect_tag(&attr.value, 0x04, "bad-token", "messageDigest")?;
                    saw_message_digest = crate::ct_eq(
                        content(token_der, &attr.value),
                        &cms_digest.digest(&tst_info_der),
                    );
                }
                oid::SIGNING_TIME => {
                    let signing_time = parse_time(token_der, &attr.value)?;
                    if (signing_time - gen_time).abs() > 24 * 3600 {
                        return fail("bad-time", "signingTime disagrees with genTime");
                    }
                }
                _ => {}
            }
        }
        if !saw_content_type || !saw_message_digest {
            return fail(
                "bad-token",
                "signedAttrs must bind contentType and messageDigest of the TSTInfo",
            );
        }
        let mut bytes = raw(token_der, &attrs_node).to_vec();
        bytes[0] = 0x31; // SET OF encoding is the signature input
        bytes
    } else {
        tst_info_der.clone()
    };

    let pinned: Vec<&ParsedCertificate> = parts
        .certificates
        .iter()
        .filter(|cert| trusted.contains(&cert.spki_sha256()))
        .collect();
    if pinned.len() != 1 {
        return fail(
            "untrusted-tsa",
            "token does not embed exactly one certificate with a pinned SPKI",
        );
    }
    let cert = pinned[0];
    if gen_time < cert.not_before || gen_time > cert.not_after {
        return fail(
            "bad-cert",
            "genTime is outside the TSA certificate validity window",
        );
    }
    if signer.version == 1 {
        match (&signer.sid_issuer_raw, signer.sid_serial) {
            (Some(issuer), Some(serial)) if *issuer == cert.issuer_raw && serial == cert.serial => {
            }
            _ => {
                return fail(
                    "bad-token",
                    "SignerInfo sid does not name the pinned certificate",
                )
            }
        }
    } else if signer.version != 3 {
        return fail("bad-token", "unsupported SignerInfo version");
    }
    if !verify_cms_signature(
        &signer.signature_algorithm_oid,
        signer.signature_has_parameters,
        cms_digest,
        &signed_bytes,
        &signer.signature,
        cert,
    ) {
        return fail(
            "bad-signature",
            "TSA CMS signature does not verify with the pinned key",
        );
    }
    Ok(VerifiedTimestamp {
        gen_time,
        serial_hex: format!("{serial:x}"),
        policy_oid: policy,
        nonce: nonce.map(|n| n.to_string()),
        hash_algorithm: imprint_hash,
        digest: imprint_digest,
        tsa_spki_sha256: cert.spki_sha256(),
        signature_algorithm_oid: signer.signature_algorithm_oid,
    })
}

// ------------------------------------------------------------------ hybrid PAdES

/// One verified hybrid signer.
#[derive(Debug, Clone)]
pub struct VerifiedPadesSigner {
    /// "Ed25519" or "ML-DSA-65".
    pub algorithm: &'static str,
    /// Pinned SPKI fingerprint (hex).
    pub spki_sha256: String,
    /// signingTime attribute (unix seconds).
    pub signing_time: i64,
    /// Verified signature timestamp (B-T).
    pub signature_timestamp: VerifiedTimestamp,
}

/// Signed attributes (SET OF DER) both hybrid signers sign:
/// contentType=data, messageDigest=ByteRange digest, signingTime.
/// Sorted DER, exactly as the TS builder emitted.
pub fn hybrid_signed_attrs(
    hash_algorithm: HashAlgorithm,
    byte_range_digest: &[u8],
    signing_time_unix: i64,
) -> Result<Vec<u8>, PadesError> {
    if byte_range_digest.len() != hash_algorithm.byte_len() {
        return fail("bad-imprint", "ByteRange digest length mismatch");
    }
    let attrs = alloc::vec![
        seq(&[oid_der(oid::CONTENT_TYPE), set_of(&[oid_der(oid::DATA)])]),
        seq(&[
            oid_der(oid::MESSAGE_DIGEST),
            set_of(&[der_tlv(0x04, byte_range_digest)]),
        ]),
        seq(&[
            oid_der(oid::SIGNING_TIME),
            set_of(&[generalized_time_der(signing_time_unix)]),
        ]),
    ];
    Ok(set_of(&attrs))
}

/// Sign the hybrid signedAttrs with both keys. Returns
/// (ed25519 signature, ml-dsa-65 signature). ML-DSA hedging entropy
/// is caller-supplied (32 bytes; zero = deterministic variant).
pub fn hybrid_sign(
    hash_algorithm: HashAlgorithm,
    byte_range_digest: &[u8],
    signing_time_unix: i64,
    ed25519_seed: &[u8; 32],
    mldsa65_seed: &[u8; 32],
    mldsa65_entropy: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), PadesError> {
    let attrs = hybrid_signed_attrs(hash_algorithm, byte_range_digest, signing_time_unix)?;
    let ed_sig = ed25519_sign(ed25519_seed, &attrs).to_vec();
    let pq_sig = mldsa65_sign(mldsa65_seed, mldsa65_entropy, &attrs).ok_or(PadesError {
        code: "bad-signature",
        message: "ML-DSA-65 signing failed".to_string(),
    })?;
    Ok((ed_sig, pq_sig))
}

/// Assemble the hybrid CMS from both signatures and their RFC 3161
/// signature-timestamp tokens. There is no assembly path that emits
/// an unstamped or single signer.
#[allow(clippy::too_many_arguments)]
pub fn assemble_hybrid_pades_cms(
    hash_algorithm: HashAlgorithm,
    byte_range_digest: &[u8],
    signing_time_unix: i64,
    ed25519_certificate_der: &[u8],
    ed25519_signature: &[u8],
    ed25519_timestamp_token: &[u8],
    mldsa65_certificate_der: &[u8],
    mldsa65_signature: &[u8],
    mldsa65_timestamp_token: &[u8],
) -> Result<Vec<u8>, PadesError> {
    let attrs_set = hybrid_signed_attrs(hash_algorithm, byte_range_digest, signing_time_unix)?;
    // signedAttrs in SignerInfo is [0] IMPLICIT: same content, tag a0.
    let mut attrs_implicit = attrs_set.clone();
    attrs_implicit[0] = 0xa0;
    let legs = [
        (
            ed25519_certificate_der,
            oid::ED25519,
            ed25519_signature,
            ed25519_timestamp_token,
        ),
        (
            mldsa65_certificate_der,
            oid::ML_DSA_65,
            mldsa65_signature,
            mldsa65_timestamp_token,
        ),
    ];
    let mut signer_infos = Vec::new();
    for (cert_der, sig_oid, signature, token) in legs {
        let cert = parse_certificate(cert_der)?;
        if cert.spki_algorithm_oid != sig_oid {
            return fail("bad-cert", "signer certificate SPKI does not match its leg");
        }
        // Serial as DER INTEGER from the parsed value (profile
        // serials fit u128; re-encoding is minimal DER).
        let mut serial_bytes = Vec::new();
        let mut x = cert.serial;
        loop {
            serial_bytes.push((x & 0xff) as u8);
            x >>= 8;
            if x == 0 {
                break;
            }
        }
        serial_bytes.reverse();
        if serial_bytes[0] & 0x80 != 0 {
            serial_bytes.insert(0, 0);
        }
        signer_infos.push(seq(&[
            int_der(1),
            seq(&[cert.issuer_raw.clone(), der_tlv(0x02, &serial_bytes)]),
            algorithm_identifier(hash_algorithm.oid()),
            attrs_implicit.clone(),
            algorithm_identifier(sig_oid),
            der_tlv(0x04, signature),
            der_tlv(
                0xa1,
                &seq(&[oid_der(oid::SIGNATURE_TIMESTAMP), set_of(&[token.to_vec()])]),
            ),
        ]));
    }
    let signed_data = seq(&[
        int_der(1),
        set_of(&[algorithm_identifier(hash_algorithm.oid())]),
        seq(&[oid_der(oid::DATA)]),
        der_tlv(
            0xa0,
            &[
                ed25519_certificate_der.to_vec(),
                mldsa65_certificate_der.to_vec(),
            ]
            .concat(),
        ),
        set_of(&signer_infos),
    ]);
    Ok(seq(&[
        oid_der(oid::SIGNED_DATA),
        der_tlv(0xa0, &signed_data),
    ]))
}

/// Verify the hybrid CMS against the PDF ByteRange digest. Throws
/// (Err) on any gap; both signers + both signature timestamps are
/// required and SPKI-pinned.
#[allow(clippy::too_many_arguments)]
pub fn verify_hybrid_pades_cms(
    cms_der: &[u8],
    hash_algorithm: HashAlgorithm,
    byte_range_digest: &[u8],
    trusted_signer_spki_sha256: &[String],
    trusted_tsa_spki_sha256: &[String],
    now_unix: i64,
) -> Result<Vec<VerifiedPadesSigner>, PadesError> {
    if byte_range_digest.len() != hash_algorithm.byte_len() {
        return fail("bad-imprint", "ByteRange digest length mismatch");
    }
    let trusted_signers: Vec<String> = trusted_signer_spki_sha256
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let parts = parse_signed_data(cms_der, "bad-cms")?;
    if parts.encap_oid != oid::DATA || parts.econtent.is_some() {
        return fail(
            "bad-cms",
            "PAdES CMS must be detached (eContentType data, no eContent)",
        );
    }
    if parts.signer_nodes.len() != 2 {
        return fail(
            "downgrade",
            "hybrid PAdES requires exactly two SignerInfos (Ed25519 + ML-DSA-65)",
        );
    }
    let pinned_certs: Vec<&ParsedCertificate> = parts
        .certificates
        .iter()
        .filter(|cert| trusted_signers.contains(&cert.spki_sha256()))
        .collect();
    if pinned_certs.len() != 2 || parts.certificates.len() != 2 {
        return fail(
            "untrusted-signer",
            "CMS must embed exactly the two pinned signer certificates",
        );
    }

    let mut signers: Vec<VerifiedPadesSigner> = Vec::new();
    for signer_node in &parts.signer_nodes {
        let signer = parse_signer(cms_der, signer_node, "bad-cms")?;
        if signer.version != 1 {
            return fail(
                "bad-cms",
                "SignerInfo version must be 1 (issuerAndSerialNumber)",
            );
        }
        let cert = pinned_certs
            .iter()
            .find(|c| {
                signer.sid_issuer_raw.as_deref() == Some(c.issuer_raw.as_slice())
                    && signer.sid_serial == Some(c.serial)
            })
            .ok_or(PadesError {
                code: "untrusted-signer",
                message: "SignerInfo does not name a pinned certificate".to_string(),
            })?;
        if signer.digest_algorithm != Some(hash_algorithm) {
            return fail("bad-cms", "SignerInfo digest algorithm mismatch");
        }
        let attrs_node = signer.signed_attrs.ok_or(PadesError {
            code: "bad-cms",
            message: "signedAttrs are required in the hybrid profile".to_string(),
        })?;
        let algorithm: &'static str = match signer.signature_algorithm_oid.as_str() {
            oid::ED25519 => "Ed25519",
            oid::ML_DSA_65 => "ML-DSA-65",
            other => {
                return fail(
                    "downgrade",
                    format!("unsupported PAdES signature algorithm {other}"),
                );
            }
        };
        if signers.iter().any(|s| s.algorithm == algorithm) {
            return fail("downgrade", format!("duplicate {algorithm} SignerInfo"));
        }
        let attrs = parse_attrs(cms_der, &attrs_node, "bad-cms", true)?;
        let mut saw_content_type = false;
        let mut saw_message_digest = false;
        let mut signing_time: Option<i64> = None;
        for attr in &attrs {
            match attr.oid.as_str() {
                oid::CONTENT_TYPE => {
                    saw_content_type = oid_string(cms_der, &attr.value)? == oid::DATA;
                }
                oid::MESSAGE_DIGEST => {
                    expect_tag(&attr.value, 0x04, "bad-cms", "messageDigest")?;
                    saw_message_digest =
                        crate::ct_eq(content(cms_der, &attr.value), byte_range_digest);
                }
                oid::SIGNING_TIME => signing_time = Some(parse_time(cms_der, &attr.value)?),
                _ => {}
            }
        }
        let signing_time = match (saw_content_type, saw_message_digest, signing_time) {
            (true, true, Some(t)) => t,
            _ => {
                return fail(
                    "bad-cms",
                    "signedAttrs must bind contentType, ByteRange messageDigest and signingTime",
                );
            }
        };
        if signing_time < cert.not_before || signing_time > cert.not_after {
            return fail(
                "bad-cert",
                "signingTime outside signer certificate validity",
            );
        }
        let mut signed_bytes = raw(cms_der, &attrs_node).to_vec();
        signed_bytes[0] = 0x31;
        if !verify_cms_signature(
            &signer.signature_algorithm_oid,
            signer.signature_has_parameters,
            hash_algorithm,
            &signed_bytes,
            &signer.signature,
            cert,
        ) {
            return fail(
                "bad-signature",
                format!("{algorithm} PAdES signature does not verify"),
            );
        }
        // Unsigned attributes: exactly one signature-time-stamp token.
        let unsigned = signer.unsigned_attrs.ok_or(PadesError {
            code: "bad-cms",
            message: "signature timestamp (PAdES B-T) is required in the LTA profile".to_string(),
        })?;
        let unsigned_attrs = parse_attrs(cms_der, &unsigned, "bad-cms", false)?;
        let mut signature_timestamp: Option<VerifiedTimestamp> = None;
        for attr in &unsigned_attrs {
            if attr.oid != oid::SIGNATURE_TIMESTAMP {
                return fail(
                    "bad-cms",
                    "only signature-time-stamp unsigned attributes are in the profile",
                );
            }
            if signature_timestamp.is_some() {
                return fail("bad-cms", "exactly one signature timestamp per signer");
            }
            signature_timestamp = Some(verify_timestamp_token(
                raw(cms_der, &attr.value),
                hash_algorithm,
                &hash_algorithm.digest(&signer.signature),
                trusted_tsa_spki_sha256,
                now_unix,
                300,
                None,
                None,
            )?);
        }
        let signature_timestamp = signature_timestamp.ok_or(PadesError {
            code: "bad-cms",
            message: "signature timestamp (PAdES B-T) is required in the LTA profile".to_string(),
        })?;
        if signature_timestamp.gen_time < signing_time {
            return fail("bad-time", "signature timestamp predates signingTime");
        }
        signers.push(VerifiedPadesSigner {
            algorithm,
            spki_sha256: cert.spki_sha256(),
            signing_time,
            signature_timestamp,
        });
    }
    if !signers.iter().any(|s| s.algorithm == "Ed25519")
        || !signers.iter().any(|s| s.algorithm == "ML-DSA-65")
    {
        return fail(
            "downgrade",
            "both Ed25519 and ML-DSA-65 signers are required",
        );
    }
    Ok(signers)
}

// Keep der_read referenced for the fuzz/Kani surface parity check.
#[allow(dead_code)]
fn _der_read_parity(bytes: &[u8]) -> bool {
    der_read(bytes, 0).is_ok()
}

// ------------------------------------------------------------------ name constraints
// Pinnacle spoor1: RFC 5280 4.2.1.10 nameConstraints are parsed and
// enforced in path validation (previously a critical NC refused as
// unknown-critical). Permitted/excluded subtrees for dNSName,
// rfc822Name, uniformResourceIdentifier, iPAddress and directoryName;
// any other GeneralName form refuses while constraints are active
// (fail-closed, never silently unconstrained).

fn parse_general_name(bytes: &[u8], node: &DerNode) -> Result<GeneralName, PadesError> {
    let c = content(bytes, node);
    let text = |b: &[u8]| -> Result<String, PadesError> {
        core::str::from_utf8(b)
            .map(|s| s.to_ascii_lowercase())
            .map_err(|_| PadesError {
                code: "bad-cert",
                message: "GeneralName is not ASCII".to_string(),
            })
    };
    Ok(match node.tag {
        0x81 => GeneralName::Email(text(c)?),
        0x82 => GeneralName::Dns(text(c)?),
        0xa4 => {
            let inner = children(bytes, node, "bad-cert")?;
            if inner.len() != 1 || inner[0].tag != 0x30 {
                return fail("bad-cert", "malformed directoryName GeneralName");
            }
            GeneralName::DirectoryName(raw(bytes, &inner[0]).to_vec())
        }
        0x86 => GeneralName::Uri(text(c)?),
        0x87 => GeneralName::Ip(c.to_vec()),
        other => GeneralName::Other(other),
    })
}

fn parse_general_names(value: &[u8]) -> Result<Vec<GeneralName>, PadesError> {
    let node = der_parse(value).map_err(|_| PadesError {
        code: "bad-cert",
        message: "subjectAltName DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-cert", "subjectAltName")?;
    let mut out = Vec::new();
    for name in children(value, &node, "bad-cert")? {
        out.push(parse_general_name(value, &name)?);
    }
    if out.is_empty() {
        return fail("bad-cert", "empty subjectAltName");
    }
    Ok(out)
}

fn parse_oid_sequence(value: &[u8]) -> Result<Vec<String>, PadesError> {
    let node = der_parse(value).map_err(|_| PadesError {
        code: "bad-cert",
        message: "extKeyUsage DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-cert", "extKeyUsage")?;
    let mut out = Vec::new();
    for oid_node in children(value, &node, "bad-cert")? {
        out.push(oid_string(value, &oid_node)?);
    }
    if out.is_empty() {
        return fail("bad-cert", "empty extKeyUsage");
    }
    Ok(out)
}

fn parse_name_constraints(value: &[u8]) -> Result<NameConstraints, PadesError> {
    let node = der_parse(value).map_err(|_| PadesError {
        code: "bad-cert",
        message: "nameConstraints DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-cert", "nameConstraints")?;
    let mut permitted = Vec::new();
    let mut excluded = Vec::new();
    for part in children(value, &node, "bad-cert")? {
        let target = match part.tag {
            0xa0 => &mut permitted,
            0xa1 => &mut excluded,
            _ => return fail("bad-cert", "malformed nameConstraints subtree tag"),
        };
        let subtrees = children(value, &part, "bad-cert")?;
        if subtrees.is_empty() {
            return fail("bad-cert", "empty nameConstraints subtree list");
        }
        for subtree in subtrees {
            expect_tag(&subtree, 0x30, "bad-cert", "GeneralSubtree")?;
            let fields = children(value, &subtree, "bad-cert")?;
            if fields.is_empty() {
                return fail("bad-cert", "empty GeneralSubtree");
            }
            // minimum [0] must be 0/absent, maximum [1] must be
            // absent (RFC 5280: both are not used in this profile).
            for extra in &fields[1..] {
                if extra.tag == 0x81 {
                    return fail("bad-cert", "nameConstraints maximum not in profile");
                }
                if extra.tag != 0x80 || content(value, extra) != [0] {
                    return fail("bad-cert", "nameConstraints minimum must be zero");
                }
            }
            target.push(parse_general_name(value, &fields[0])?);
        }
    }
    if permitted.is_empty() && excluded.is_empty() {
        return fail("bad-cert", "nameConstraints with no subtrees");
    }
    Ok(NameConstraints {
        permitted,
        excluded,
    })
}

fn dns_matches(host: &str, constraint: &str) -> bool {
    let c = constraint.strip_prefix('.').unwrap_or(constraint);
    if c.is_empty() {
        return true;
    }
    host == c || host.ends_with(&format!(".{c}"))
}

fn email_matches(email: &str, constraint: &str) -> bool {
    if let Some((_, host)) = constraint.split_once('@') {
        return email == constraint && !host.is_empty();
    }
    let Some((_, host)) = email.split_once('@') else {
        return false;
    };
    if let Some(domain) = constraint.strip_prefix('.') {
        host != domain && host.ends_with(&format!(".{domain}"))
    } else {
        host == constraint
    }
}

fn uri_host(uri: &str) -> Option<&str> {
    let rest = uri.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    host_port.split(':').next()
}

fn ip_matches(ip: &[u8], constraint: &[u8]) -> bool {
    // Constraint is address||mask (8 bytes v4, 32 bytes v6).
    if constraint.len() != ip.len() * 2 {
        return false;
    }
    let (addr, mask) = constraint.split_at(ip.len());
    ip.iter()
        .zip(addr.iter().zip(mask.iter()))
        .all(|(i, (a, m))| i & m == a & m)
}

fn dn_within(subject_der: &[u8], constraint_der: &[u8]) -> bool {
    // Constraint RDNs must be a prefix of the subject RDN sequence
    // (C=BE,O=ROUT constrains C=BE,O=ROUT,CN=signer).
    let (Ok(s_node), Ok(c_node)) = (der_parse(subject_der), der_parse(constraint_der)) else {
        return false;
    };
    let (Ok(s_rdns), Ok(c_rdns)) = (
        children(subject_der, &s_node, "bad-cert"),
        children(constraint_der, &c_node, "bad-cert"),
    ) else {
        return false;
    };
    if c_rdns.len() > s_rdns.len() {
        return false;
    }
    c_rdns
        .iter()
        .zip(s_rdns.iter())
        .all(|(c, s)| raw(constraint_der, c) == raw(subject_der, s))
}

fn name_within(name: &GeneralName, constraint: &GeneralName) -> Option<bool> {
    // None = different name form (constraint does not speak to it).
    Some(match (name, constraint) {
        (GeneralName::Dns(host), GeneralName::Dns(c)) => dns_matches(host, c),
        (GeneralName::Email(email), GeneralName::Email(c)) => email_matches(email, c),
        (GeneralName::Uri(uri), GeneralName::Uri(c)) => match uri_host(uri) {
            Some(host) => dns_matches(host, c.strip_prefix('.').unwrap_or(c)),
            None => false,
        },
        (GeneralName::Ip(ip), GeneralName::Ip(c)) => ip_matches(ip, c),
        (GeneralName::DirectoryName(dn), GeneralName::DirectoryName(c)) => dn_within(dn, c),
        _ => return None,
    })
}

fn check_name_constraints(
    cert: &ParsedCertificate,
    active: &[NameConstraints],
) -> Result<(), PadesError> {
    if active.is_empty() {
        return Ok(());
    }
    let mut names: Vec<GeneralName> = cert.san_names.clone();
    names.push(GeneralName::DirectoryName(cert.subject_raw.clone()));
    for name in &names {
        if matches!(name, GeneralName::Other(_)) {
            return fail(
                "name-constraint",
                "unsupported GeneralName form under active nameConstraints",
            );
        }
        for nc in active {
            for excluded in &nc.excluded {
                if name_within(name, excluded) == Some(true) {
                    return fail("name-constraint", "name in excluded subtree");
                }
            }
            if !nc.permitted.is_empty() {
                let mut spoke = false;
                let mut allowed = false;
                for permitted in &nc.permitted {
                    match name_within(name, permitted) {
                        Some(true) => {
                            spoke = true;
                            allowed = true;
                        }
                        Some(false) => spoke = true,
                        None => {}
                    }
                }
                // Permitted subtrees constrain only the name
                // forms they name (RFC 5280 6.1.4): a DNS-only
                // constraint does not constrain the subject DN.
                if spoke && !allowed {
                    return fail("name-constraint", "name outside permitted subtrees");
                }
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ chain + CRL revocation
//
// Apex wave5: the profile above pins signer/TSA SPKIs, which needs
// no chain building. This section is the opt-in second gate for
// issuers that are NOT pinned: strict RFC 5280 path validation to
// a caller-supplied trust anchor plus RFC 5280 CRL revocation, in
// the same in-profile algorithms (Ed25519, ML-DSA-65, P-256 ECDSA;
// RSA/P-384/P-521 issuers fail closed like CMS signatures).
// Fail-closed rules beyond the RFC minimum: unknown critical
// extensions refuse, CA certificates must carry basicConstraints
// cA=TRUE (v1/v3-without-extensions issuers refuse), keyUsage when
// present must permit the use, pathLenConstraint is enforced,
// CRLs must carry nextUpdate and be fresh at `now`, and with
// `require_crl` every non-anchor certificate needs a fresh CRL
// from its issuer (a missing CRL is a refusal, never a pass).
// Name constraints ARE implemented (pinnacle spoor1, above) and
// enforced for every certificate below the constraining CA. OCSP
// is implemented below and wired into the same verification path.
// Delta CRLs and indirect CRLs remain out of scope and refuse.

/// Parsed CRL (profile fields only).
#[derive(Debug, Clone)]
pub struct ParsedCrl {
    /// Issuer Name DER.
    pub issuer_raw: Vec<u8>,
    /// thisUpdate (unix seconds).
    pub this_update: i64,
    /// nextUpdate (unix seconds), if present.
    pub next_update: Option<i64>,
    /// Revoked serial numbers.
    pub revoked_serials: Vec<u128>,
    /// Critical extension OIDs this profile does not evaluate.
    pub unknown_critical_extensions: Vec<String>,
    tbs_raw: Vec<u8>,
    signature_algorithm_oid: String,
    signature_has_parameters: bool,
    signature_bytes: Vec<u8>,
}

/// Parse a DER CRL (CertificateList). Structural only; signature
/// and freshness are checked in `verify_certificate_chain`.
pub fn parse_crl(der: &[u8]) -> Result<ParsedCrl, PadesError> {
    let node = der_parse(der).map_err(|_| PadesError {
        code: "bad-crl",
        message: "CRL DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-crl", "certificateList")?;
    let parts = children(der, &node, "bad-crl")?;
    if parts.len() != 3 {
        return fail(
            "bad-crl",
            "CRL must have tbs/signatureAlgorithm/signatureValue",
        );
    }
    expect_tag(&parts[0], 0x30, "bad-crl", "tbsCertList")?;
    let fields = children(der, &parts[0], "bad-crl")?;
    let mut i = 0;
    if fields.first().map(|f| f.tag) == Some(0x02) {
        i = 1; // version (v2 = 1)
    }
    if fields.len() < i + 3 {
        return fail("bad-crl", "tbsCertList too short");
    }
    let (tbs_sig_oid, _) = algorithm_oid(der, &fields[i])?;
    let (signature_algorithm_oid, _) = algorithm_oid(der, &parts[1])?;
    if tbs_sig_oid != signature_algorithm_oid {
        return fail("bad-crl", "CRL tbs signature algorithm differs from outer");
    }
    let issuer_raw = raw(der, &fields[i + 1]).to_vec();
    let this_update = parse_time(der, &fields[i + 2])?;
    let mut next_update = None;
    let mut revoked_serials = Vec::new();
    let mut unknown_critical_extensions = Vec::new();
    for field in &fields[i + 3..] {
        match field.tag {
            0x17 | 0x18 => {
                if next_update.is_some() {
                    return fail("bad-crl", "duplicate CRL nextUpdate");
                }
                next_update = Some(parse_time(der, field)?);
            }
            0x30 => {
                // revokedCertificates SEQUENCE OF { serial,
                // revocationDate, entryExtensions OPTIONAL }
                for entry in children(der, field, "bad-crl")? {
                    expect_tag(&entry, 0x30, "bad-crl", "revokedCertificate")?;
                    let e = children(der, &entry, "bad-crl")?;
                    if e.len() < 2 || e.len() > 3 {
                        return fail("bad-crl", "malformed revokedCertificate entry");
                    }
                    revoked_serials.push(integer_u128(der, &e[0])?);
                    let _revoked_at = parse_time(der, &e[1])?;
                    if e.len() == 3 {
                        expect_tag(&e[2], 0x30, "bad-crl", "entry extensions")?;
                        for ext in children(der, &e[2], "bad-crl")? {
                            let (ext_oid, critical, _v) = parse_extension(der, &ext)?;
                            // reasonCode / invalidityDate /
                            // certificateIssuer (indirect CRL) —
                            // certificateIssuer changes semantics,
                            // so it refuses even when non-critical.
                            if ext_oid == "2.5.29.29" {
                                return fail("bad-crl", "indirect CRL not in profile");
                            }
                            if critical && ext_oid != "2.5.29.21" && ext_oid != "2.5.29.24" {
                                unknown_critical_extensions.push(ext_oid);
                            }
                        }
                    }
                }
            }
            0xa0 => {
                let wrap = children(der, field, "bad-crl")?;
                if wrap.len() != 1 {
                    return fail("bad-crl", "malformed CRL extensions [0]");
                }
                expect_tag(&wrap[0], 0x30, "bad-crl", "CRL extensions")?;
                for ext in children(der, &wrap[0], "bad-crl")? {
                    let (ext_oid, critical, _v) = parse_extension(der, &ext)?;
                    match ext_oid.as_str() {
                        // authorityKeyIdentifier, issuerAltName,
                        // cRLNumber: evaluated-or-benign here.
                        "2.5.29.35" | "2.5.29.18" | "2.5.29.20" => {}
                        // deltaCRLIndicator: a delta CRL must never
                        // be read as a complete CRL.
                        "2.5.29.27" => return fail("bad-crl", "delta CRL not in profile"),
                        _ => {
                            if critical {
                                unknown_critical_extensions.push(ext_oid);
                            }
                        }
                    }
                }
            }
            other => {
                return fail(
                    "bad-crl",
                    format!("unexpected tbsCertList tag 0x{other:02x}"),
                );
            }
        }
    }
    if let Some(next) = next_update {
        if next <= this_update {
            return fail("bad-crl", "CRL nextUpdate not after thisUpdate");
        }
    }
    expect_tag(&parts[2], 0x03, "bad-crl", "CRL signatureValue")?;
    let sig_content = content(der, &parts[2]);
    if sig_content.is_empty() || sig_content[0] != 0 {
        return fail("bad-crl", "CRL signatureValue must have zero unused bits");
    }
    Ok(ParsedCrl {
        issuer_raw,
        this_update,
        next_update,
        revoked_serials,
        unknown_critical_extensions,
        tbs_raw: raw(der, &parts[0]).to_vec(),
        signature_algorithm_oid,
        signature_has_parameters: algorithm_has_parameters(der, &parts[1])?,
        signature_bytes: sig_content[1..].to_vec(),
    })
}

/// keyUsage bit test (bit 0 = digitalSignature, 5 = keyCertSign,
/// 6 = cRLSign). Absent extension permits (caller decides policy).
fn key_usage_permits(cert: &ParsedCertificate, bit: usize) -> bool {
    match &cert.key_usage {
        None => true,
        Some(bytes) => bytes
            .get(bit / 8)
            .map(|b| b & (0x80 >> (bit % 8)) != 0)
            .unwrap_or(false),
    }
}

/// Verify `cert` was signed by `issuer` (in-profile algorithms).
fn signature_digest(oid_str: &str) -> HashAlgorithm {
    match oid_str {
        oid::ECDSA_SHA384 => HashAlgorithm::Sha384,
        oid::ECDSA_SHA512 => HashAlgorithm::Sha512,
        _ => HashAlgorithm::Sha256,
    }
}

fn verify_cert_signature(cert: &ParsedCertificate, issuer: &ParsedCertificate) -> bool {
    verify_cms_signature(
        &cert.signature_algorithm_oid,
        cert.signature_has_parameters,
        signature_digest(&cert.signature_algorithm_oid),
        &cert.tbs_raw,
        &cert.signature_bytes,
        issuer,
    )
}

/// A validated path, leaf first, trust anchor last.
#[derive(Debug, Clone)]
pub struct VerifiedChain {
    /// SPKI SHA-256 fingerprints, leaf -> anchor.
    pub spki_sha256_path: Vec<String>,
    /// Serial numbers, leaf -> anchor.
    pub serial_path: Vec<u128>,
}

/// Strict path validation + CRL revocation. `intermediates` is an
/// unordered pool; `trust_anchors` are DER certificates whose
/// self-signature and CA status are verified before use (the
/// caller pins the anchor set itself). With `require_crl`, every
/// non-anchor certificate needs a fresh, correctly signed CRL
/// from its issuer in `crls` and must not be listed in it; without
/// it, any supplied CRL is still fully checked and enforced.
pub fn verify_certificate_chain(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    trust_anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    now_unix: i64,
    require_crl: bool,
) -> Result<VerifiedChain, PadesError> {
    verify_chain_inner(
        leaf_der,
        intermediates,
        trust_anchors,
        crls,
        now_unix,
        require_crl,
        &[],
        false,
        None,
    )
}

/// Chain + CRL + OCSP: same path validation, plus RFC 6960 OCSP
/// revocation wired into the verification path. Supplied OCSP
/// responses that match a path certificate are always fully
/// verified and enforced; with `require_ocsp`, every non-anchor
/// certificate needs a fresh, correctly signed `good` response.
/// `expected_nonce`, when supplied, must match the response nonce
/// (replay binding); an unexpected nonce refuses.
#[allow(clippy::too_many_arguments)]
pub fn verify_certificate_chain_with_ocsp(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    trust_anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    now_unix: i64,
    require_crl: bool,
    ocsp_responses: &[Vec<u8>],
    require_ocsp: bool,
    expected_nonce: Option<&[u8]>,
) -> Result<VerifiedChain, PadesError> {
    verify_chain_inner(
        leaf_der,
        intermediates,
        trust_anchors,
        crls,
        now_unix,
        require_crl,
        ocsp_responses,
        require_ocsp,
        expected_nonce,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_chain_inner(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    trust_anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    now_unix: i64,
    require_crl: bool,
    ocsp_responses: &[Vec<u8>],
    require_ocsp: bool,
    expected_nonce: Option<&[u8]>,
) -> Result<VerifiedChain, PadesError> {
    const MAX_DEPTH: usize = 8;
    if trust_anchors.is_empty() {
        return fail("bad-chain", "at least one trust anchor is required");
    }
    let leaf = parse_certificate(leaf_der)?;
    let mut pool: Vec<ParsedCertificate> = Vec::new();
    for der in intermediates {
        pool.push(parse_certificate(der)?);
    }
    let mut anchors: Vec<ParsedCertificate> = Vec::new();
    for der in trust_anchors {
        anchors.push(parse_certificate(der)?);
    }
    let mut parsed_crls: Vec<ParsedCrl> = Vec::new();
    for der in crls {
        parsed_crls.push(parse_crl(der)?);
    }

    // Build leaf -> ... -> anchor by issuer/subject byte equality.
    // Signature checks happen per link below; building only on
    // names first keeps loop/depth handling explicit.
    let mut path: Vec<ParsedCertificate> = alloc::vec![leaf];
    loop {
        if path.len() > MAX_DEPTH {
            return fail("bad-chain", "certificate path too deep");
        }
        let current = path.last().expect("path non-empty");
        if let Some(anchor) = anchors.iter().find(|a| a.subject_raw == current.issuer_raw) {
            // Anchor must be self-issued and self-signed.
            if anchor.issuer_raw != anchor.subject_raw || !verify_cert_signature(anchor, anchor) {
                return fail("untrusted-anchor", "trust anchor is not self-signed");
            }
            if current.raw != anchor.raw {
                path.push(anchor.clone());
            }
            break;
        }
        let next = pool
            .iter()
            .find(|c| c.subject_raw == current.issuer_raw)
            .cloned();
        match next {
            Some(cert) => {
                if path.iter().any(|c| c.raw == cert.raw) {
                    return fail("bad-chain", "certificate path loops");
                }
                path.push(cert);
            }
            None => {
                return fail("bad-chain", "no issuer found up to a trust anchor");
            }
        }
    }

    // Per-certificate checks.
    for (depth, cert) in path.iter().enumerate() {
        let is_leaf = depth == 0;
        let is_anchor = depth == path.len() - 1;
        if !cert.unknown_critical_extensions.is_empty() {
            return fail(
                "bad-chain",
                format!(
                    "unknown critical extension {}",
                    cert.unknown_critical_extensions[0]
                ),
            );
        }
        if now_unix < cert.not_before || now_unix > cert.not_after {
            return fail("expired", "certificate outside its validity window");
        }
        if is_leaf {
            if cert.is_ca == Some(true) {
                return fail("bad-chain", "leaf certificate is a CA certificate");
            }
            if !key_usage_permits(cert, 0) {
                return fail("bad-chain", "leaf keyUsage lacks digitalSignature");
            }
        } else {
            if cert.is_ca != Some(true) {
                return fail("bad-chain", "issuer is not a CA certificate");
            }
            if !key_usage_permits(cert, 5) {
                return fail("bad-chain", "issuer keyUsage lacks keyCertSign");
            }
            // pathLen: CA certificates below this one (excluding
            // the leaf) must not exceed the constraint.
            if let Some(path_len) = cert.path_len {
                let ca_below = depth - 1; // intermediates between leaf and here
                if ca_below as u128 > path_len {
                    return fail("bad-chain", "pathLenConstraint exceeded");
                }
            }
        }
        // Link signature (anchor self-signature checked above).
        if !is_anchor {
            let issuer = &path[depth + 1];
            if cert.issuer_raw != issuer.subject_raw || !verify_cert_signature(cert, issuer) {
                return fail("bad-signature", "certificate signature does not verify");
            }
        }
    }

    // Name constraints: accumulate from the anchor down; each
    // certificate is checked against constraints imposed by CAs
    // above it (anchor constraints included, stricter than RFC
    // minimum), then a CA's own constraints join the active set.
    {
        let mut active: Vec<NameConstraints> = Vec::new();
        for cert in path.iter().rev() {
            check_name_constraints(cert, &active)?;
            if cert.is_ca == Some(true) {
                if let Some(nc) = &cert.name_constraints {
                    active.push(nc.clone());
                }
            }
        }
    }

    // Revocation: every non-anchor certificate against CRLs from
    // its issuer. A supplied CRL that is stale, mis-signed or
    // carries unknown critical extensions refuses the path even
    // when it does not list the serial.
    for depth in 0..path.len() - 1 {
        let cert = &path[depth];
        let issuer = &path[depth + 1];
        let mut checked = false;
        for crl in parsed_crls
            .iter()
            .filter(|c| c.issuer_raw == issuer.subject_raw)
        {
            checked = true;
            if !crl.unknown_critical_extensions.is_empty() {
                return fail(
                    "bad-crl",
                    format!(
                        "unknown critical CRL extension {}",
                        crl.unknown_critical_extensions[0]
                    ),
                );
            }
            if !key_usage_permits(issuer, 6) {
                return fail("bad-crl", "CRL issuer keyUsage lacks cRLSign");
            }
            let fresh = crl.this_update <= now_unix
                && crl.next_update.map(|n| now_unix < n).unwrap_or(false);
            if !fresh {
                return fail("stale-crl", "CRL is not fresh at validation time");
            }
            if !verify_cms_signature(
                &crl.signature_algorithm_oid,
                crl.signature_has_parameters,
                signature_digest(&crl.signature_algorithm_oid),
                &crl.tbs_raw,
                &crl.signature_bytes,
                issuer,
            ) {
                return fail("bad-signature", "CRL signature does not verify");
            }
            if crl.revoked_serials.contains(&cert.serial) {
                return fail("revoked", "certificate serial is revoked");
            }
        }
        if require_crl && !checked {
            return fail("missing-crl", "no CRL supplied for issuer");
        }
        // OCSP: supplied responses matching this certificate are
        // always enforced; require_ocsp makes a missing response
        // a refusal, never a pass.
        let mut ocsp_checked = false;
        for response in ocsp_responses {
            if ocsp_matches_cert(response, cert, issuer) {
                ocsp_checked = true;
                verify_ocsp_response(response, cert, issuer, now_unix, expected_nonce)?;
            }
        }
        if require_ocsp && !ocsp_checked {
            return fail("missing-ocsp", "no OCSP response supplied for issuer");
        }
    }

    Ok(VerifiedChain {
        spki_sha256_path: path.iter().map(|c| c.spki_sha256()).collect(),
        serial_path: path.iter().map(|c| c.serial).collect(),
    })
}

// ------------------------------------------------------------------ opt-in CMS chain profile
//
// Apex wave6: wire the wave5 chain/CRL gate into CMS verification
// as an explicit opt-in profile. The default
// `verify_hybrid_pades_cms` trust model is unchanged (SPKI pinning
// of both signer certs + TSA). This profile runs that exact check
// first and then additionally path-validates BOTH embedded signer
// certificates to caller-supplied trust anchors with CRL
// revocation. A CMS that passes pinning but whose signer is
// revoked, expired at `now`, issued by a non-CA, or not chained to
// a supplied anchor refuses here. Intermediates and CRLs are
// caller-supplied out of band: the hybrid CMS profile embeds
// exactly the two signer certificates, so there is no in-band
// intermediate pool to build from (and no AIA/CRL fetching).
// Honest scope: the TSA certificate inside each signature
// timestamp token stays SPKI-pinned only; its chain is NOT
// validated by this profile.

/// Caller-supplied chain material for the opt-in CMS chain
/// profile. `trust_anchors` must be non-empty (an empty anchor set
/// is a profile misconfiguration, never a pass); with
/// `require_crl`, every non-anchor certificate on each signer path
/// needs a fresh CRL from its issuer.
#[derive(Debug, Clone, Copy)]
pub struct CmsChainPolicy<'a> {
    /// DER trust-anchor certificates (caller pins this set).
    pub trust_anchors: &'a [Vec<u8>],
    /// DER intermediate CA certificates (unordered pool).
    pub intermediates: &'a [Vec<u8>],
    /// DER CRLs (supplied CRLs are always fully checked and
    /// enforced, even when `require_crl` is false).
    pub crls: &'a [Vec<u8>],
    /// Refuse when an issuer on a signer path has no supplied CRL.
    pub require_crl: bool,
}

/// One hybrid signer verified under both gates: SPKI pinning (the
/// default profile) and X.509 chain + CRL revocation (opt-in).
#[derive(Debug, Clone)]
pub struct VerifiedPadesSignerWithChain {
    /// The pinned signer as verified by `verify_hybrid_pades_cms`.
    pub signer: VerifiedPadesSigner,
    /// Validated path for that signer's embedded certificate,
    /// leaf first, trust anchor last. `chain.spki_sha256_path[0]`
    /// equals `signer.spki_sha256`.
    pub chain: VerifiedChain,
}

/// Verify the hybrid CMS under the opt-in chain profile: default
/// SPKI-pinned verification first (unchanged), then strict chain +
/// CRL validation of both embedded signer certificates against
/// `policy`. Refuses on any gap in either gate; there is no path
/// that skips pinning because a chain validated, or skips the
/// chain because pinning passed.
#[allow(clippy::too_many_arguments)]
pub fn verify_hybrid_pades_cms_with_chain(
    cms_der: &[u8],
    hash_algorithm: HashAlgorithm,
    byte_range_digest: &[u8],
    trusted_signer_spki_sha256: &[String],
    trusted_tsa_spki_sha256: &[String],
    now_unix: i64,
    policy: &CmsChainPolicy<'_>,
) -> Result<Vec<VerifiedPadesSignerWithChain>, PadesError> {
    if policy.trust_anchors.is_empty() {
        return fail(
            "bad-chain",
            "opt-in chain profile requires at least one trust anchor",
        );
    }
    let signers = verify_hybrid_pades_cms(
        cms_der,
        hash_algorithm,
        byte_range_digest,
        trusted_signer_spki_sha256,
        trusted_tsa_spki_sha256,
        now_unix,
    )?;
    // Re-parse to recover the embedded signer certificates the
    // pinning gate just bound to the SignerInfos. Matching is by
    // SPKI fingerprint, the same value the pin checked.
    let parts = parse_signed_data(cms_der, "bad-cms")?;
    let mut verified = Vec::with_capacity(signers.len());
    for signer in signers {
        let cert = parts
            .certificates
            .iter()
            .find(|c| c.spki_sha256() == signer.spki_sha256)
            .ok_or(PadesError {
                code: "untrusted-signer",
                message: "verified signer certificate not embedded in CMS".to_string(),
            })?;
        let chain = verify_certificate_chain(
            &cert.raw,
            policy.intermediates,
            policy.trust_anchors,
            policy.crls,
            now_unix,
            policy.require_crl,
        )?;
        verified.push(VerifiedPadesSignerWithChain { signer, chain });
    }
    Ok(verified)
}

// ------------------------------------------------------------------ OCSP (RFC 6960)
// Pinnacle spoor1: OCSP wired into the chain/CMS verification path.
// Profile: BasicOCSPResponse, SHA-256 CertID hash only (SHA-1
// CertIDs refuse fail-closed; this core carries no SHA-1), signer
// is the issuer itself or a delegated responder certificate issued
// by that issuer carrying EKU OCSP Signing, nextUpdate required,
// nonce bound when the caller supplies one. No AIA fetching: the
// caller supplies responses out of band, like CRLs/intermediates.

/// OCSP signing EKU OID.
pub const OCSP_SIGNING_EKU: &str = "1.3.6.1.5.5.7.3.9";
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const OCSP_BASIC_OID: &str = "1.3.6.1.5.5.7.48.1.1";
const OCSP_NONCE_OID: &str = "1.3.6.1.5.5.7.48.1.2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// OCSP certStatus (RFC 6960).
pub enum OcspCertStatus {
    /// Certificate is good.
    Good,
    /// Certificate is revoked.
    Revoked,
    /// Responder does not know the certificate.
    Unknown,
}

#[derive(Debug, Clone)]
/// One parsed SingleResponse.
pub struct ParsedOcspSingle {
    /// hash algorithm oid.
    pub hash_algorithm_oid: String,
    /// issuer name hash.
    pub issuer_name_hash: Vec<u8>,
    /// issuer key hash.
    pub issuer_key_hash: Vec<u8>,
    /// serial.
    pub serial: u128,
    /// status.
    pub status: OcspCertStatus,
    /// this update.
    pub this_update: i64,
    /// next update.
    pub next_update: Option<i64>,
    /// nonce.
    pub nonce: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
/// Parsed OCSPResponse (basic response profile).
pub struct ParsedOcspResponse {
    /// response status.
    pub response_status: u128,
    /// responder name raw.
    pub responder_name_raw: Option<Vec<u8>>,
    /// produced at.
    pub produced_at: i64,
    /// singles.
    pub singles: Vec<ParsedOcspSingle>,
    /// embedded certs.
    pub embedded_certs: Vec<Vec<u8>>,
    tbs_raw: Vec<u8>,
    signature_algorithm_oid: String,
    signature_has_parameters: bool,
    signature_bytes: Vec<u8>,
}

fn bad_ocsp<T>(message: impl Into<String>) -> Result<T, PadesError> {
    fail("bad-ocsp", message)
}

/// Parse a DER OCSPResponse (structural; signature/freshness/status
/// are enforced in `verify_ocsp_response`).
pub fn parse_ocsp_response(der: &[u8]) -> Result<ParsedOcspResponse, PadesError> {
    let node = der_parse(der).map_err(|_| PadesError {
        code: "bad-ocsp",
        message: "OCSP response DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-ocsp", "OCSPResponse")?;
    let parts = children(der, &node, "bad-ocsp")?;
    if parts.is_empty() || parts.len() > 2 {
        return bad_ocsp("malformed OCSPResponse");
    }
    if parts[0].tag != 0x0a {
        return bad_ocsp("OCSP responseStatus must be ENUMERATED");
    }
    let status_content = content(der, &parts[0]);
    if status_content.len() != 1 {
        return bad_ocsp("malformed OCSP responseStatus");
    }
    let response_status = status_content[0] as u128;
    if response_status != 0 {
        return Ok(ParsedOcspResponse {
            response_status,
            responder_name_raw: None,
            produced_at: 0,
            singles: Vec::new(),
            embedded_certs: Vec::new(),
            tbs_raw: Vec::new(),
            signature_algorithm_oid: String::new(),
            signature_has_parameters: false,
            signature_bytes: Vec::new(),
        });
    }
    if parts.len() != 2 || parts[1].tag != 0xa0 {
        return bad_ocsp("successful OCSP response without responseBytes");
    }
    let wrap = children(der, &parts[1], "bad-ocsp")?;
    if wrap.len() != 1 {
        return bad_ocsp("malformed responseBytes wrapper");
    }
    expect_tag(&wrap[0], 0x30, "bad-ocsp", "ResponseBytes")?;
    let rb = children(der, &wrap[0], "bad-ocsp")?;
    if rb.len() != 2 || oid_string(der, &rb[0])? != OCSP_BASIC_OID {
        return bad_ocsp("OCSP responseType is not id-pkix-ocsp-basic");
    }
    expect_tag(&rb[1], 0x04, "bad-ocsp", "OCSP response OCTET STRING")?;
    let basic = content(der, &rb[1]);
    parse_basic_ocsp_response(basic, response_status)
}

fn parse_basic_ocsp_response(
    der: &[u8],
    response_status: u128,
) -> Result<ParsedOcspResponse, PadesError> {
    let node = der_parse(der).map_err(|_| PadesError {
        code: "bad-ocsp",
        message: "BasicOCSPResponse DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x30, "bad-ocsp", "BasicOCSPResponse")?;
    let parts = children(der, &node, "bad-ocsp")?;
    if parts.len() < 3 || parts.len() > 4 {
        return bad_ocsp("malformed BasicOCSPResponse");
    }
    expect_tag(&parts[0], 0x30, "bad-ocsp", "tbsResponseData")?;
    let (signature_algorithm_oid, _) = algorithm_oid(der, &parts[1])?;
    let signature_has_parameters = algorithm_has_parameters(der, &parts[1])?;
    expect_tag(&parts[2], 0x03, "bad-ocsp", "OCSP signatureValue")?;
    let sig_content = content(der, &parts[2]);
    if sig_content.is_empty() || sig_content[0] != 0 {
        return bad_ocsp("OCSP signatureValue must have zero unused bits");
    }
    let mut embedded_certs = Vec::new();
    if parts.len() == 4 {
        if parts[3].tag != 0xa0 {
            return bad_ocsp("malformed OCSP certs wrapper");
        }
        let wrap = children(der, &parts[3], "bad-ocsp")?;
        if wrap.len() != 1 {
            return bad_ocsp("malformed OCSP certs");
        }
        expect_tag(&wrap[0], 0x30, "bad-ocsp", "OCSP certs SEQUENCE")?;
        for cert_node in children(der, &wrap[0], "bad-ocsp")? {
            embedded_certs.push(raw(der, &cert_node).to_vec());
        }
    }
    let fields = children(der, &parts[0], "bad-ocsp")?;
    let mut i = 0;
    if fields.first().map(|f| f.tag) == Some(0xa0) {
        i = 1; // version [0] EXPLICIT
    }
    if fields.len() < i + 3 {
        return bad_ocsp("tbsResponseData too short");
    }
    // responderID: [1] EXPLICIT Name (profile) — byKey [2] is a
    // SHA-1 key hash and refuses fail-closed (no SHA-1 in core).
    let responder_name_raw = match fields[i].tag {
        0xa1 => {
            let inner = children(der, &fields[i], "bad-ocsp")?;
            if inner.len() != 1 || inner[0].tag != 0x30 {
                return bad_ocsp("malformed responderID byName");
            }
            Some(raw(der, &inner[0]).to_vec())
        }
        0xa2 => return bad_ocsp("OCSP responderID byKey not in profile"),
        _ => return bad_ocsp("malformed responderID"),
    };
    let produced_at = parse_time(der, &fields[i + 1])?;
    expect_tag(&fields[i + 2], 0x30, "bad-ocsp", "OCSP responses")?;
    let mut singles = Vec::new();
    for single_node in children(der, &fields[i + 2], "bad-ocsp")? {
        singles.push(parse_ocsp_single(der, &single_node)?);
    }
    if singles.is_empty() {
        return bad_ocsp("OCSP response with no SingleResponse");
    }
    // Response extensions [1] EXPLICIT: nonce may live here too;
    // unknown critical extensions refuse.
    let mut response_nonce = None;
    for extra in &fields[i + 3..] {
        if extra.tag != 0xa1 {
            return bad_ocsp("unexpected tbsResponseData field");
        }
        let wrap = children(der, extra, "bad-ocsp")?;
        if wrap.len() != 1 {
            return bad_ocsp("malformed OCSP responseExtensions");
        }
        for ext in children(der, &wrap[0], "bad-ocsp")? {
            let (ext_oid, critical, value) = parse_extension(der, &ext)?;
            if ext_oid == OCSP_NONCE_OID {
                response_nonce = Some(parse_ocsp_nonce(value)?);
            } else if critical {
                return bad_ocsp("unknown critical OCSP response extension");
            }
        }
    }
    if let Some(nonce) = response_nonce {
        for single in &mut singles {
            if single.nonce.is_none() {
                single.nonce = Some(nonce.clone());
            }
        }
    }
    Ok(ParsedOcspResponse {
        response_status,
        responder_name_raw,
        produced_at,
        singles,
        embedded_certs,
        tbs_raw: raw(der, &parts[0]).to_vec(),
        signature_algorithm_oid,
        signature_has_parameters,
        signature_bytes: sig_content[1..].to_vec(),
    })
}

fn parse_ocsp_nonce(value: &[u8]) -> Result<Vec<u8>, PadesError> {
    // extnValue payload is an OCTET STRING wrapping the nonce bytes
    // (some responders double-wrap; accept exactly one or two).
    let node = der_parse(value).map_err(|_| PadesError {
        code: "bad-ocsp",
        message: "OCSP nonce DER malformed".to_string(),
    })?;
    expect_tag(&node, 0x04, "bad-ocsp", "OCSP nonce")?;
    let inner = content(value, &node);
    if let Ok(inner_node) = der_parse(inner) {
        if inner_node.tag == 0x04 && inner_node.start == 0 {
            return Ok(content(inner, &inner_node).to_vec());
        }
    }
    Ok(inner.to_vec())
}

fn parse_ocsp_single(bytes: &[u8], node: &DerNode) -> Result<ParsedOcspSingle, PadesError> {
    expect_tag(node, 0x30, "bad-ocsp", "SingleResponse")?;
    let fields = children(bytes, node, "bad-ocsp")?;
    if fields.len() < 3 {
        return bad_ocsp("SingleResponse too short");
    }
    expect_tag(&fields[0], 0x30, "bad-ocsp", "CertID")?;
    let cert_id = children(bytes, &fields[0], "bad-ocsp")?;
    if cert_id.len() != 4 {
        return bad_ocsp("malformed CertID");
    }
    let (hash_algorithm_oid, _) = algorithm_oid(bytes, &cert_id[0])?;
    expect_tag(&cert_id[1], 0x04, "bad-ocsp", "issuerNameHash")?;
    expect_tag(&cert_id[2], 0x04, "bad-ocsp", "issuerKeyHash")?;
    let serial = integer_u128(bytes, &cert_id[3])?;
    let status = match fields[1].tag {
        0x80 => OcspCertStatus::Good,
        0xa1 => OcspCertStatus::Revoked,
        0xa2 => OcspCertStatus::Unknown,
        _ => return bad_ocsp("malformed certStatus"),
    };
    let this_update = parse_time(bytes, &fields[2])?;
    let mut next_update = None;
    let mut nonce = None;
    for extra in &fields[3..] {
        match extra.tag {
            0xa0 => {
                let inner = children(bytes, extra, "bad-ocsp")?;
                if inner.len() != 1 {
                    return bad_ocsp("malformed OCSP nextUpdate");
                }
                next_update = Some(parse_time(bytes, &inner[0])?);
            }
            0xa1 => {
                let wrap = children(bytes, extra, "bad-ocsp")?;
                if wrap.len() != 1 {
                    return bad_ocsp("malformed OCSP singleExtensions");
                }
                for ext in children(bytes, &wrap[0], "bad-ocsp")? {
                    let (ext_oid, critical, value) = parse_extension(bytes, &ext)?;
                    if ext_oid == OCSP_NONCE_OID {
                        nonce = Some(parse_ocsp_nonce(value)?);
                    } else if critical {
                        return bad_ocsp("unknown critical OCSP single extension");
                    }
                }
            }
            _ => return bad_ocsp("unexpected SingleResponse field"),
        }
    }
    Ok(ParsedOcspSingle {
        hash_algorithm_oid,
        issuer_name_hash: content(bytes, &cert_id[1]).to_vec(),
        issuer_key_hash: content(bytes, &cert_id[2]).to_vec(),
        serial,
        status,
        this_update,
        next_update,
        nonce,
    })
}

fn ocsp_single_matches(
    single: &ParsedOcspSingle,
    cert: &ParsedCertificate,
    issuer: &ParsedCertificate,
) -> bool {
    single.hash_algorithm_oid == SHA256_OID
        && single.serial == cert.serial
        && single.issuer_name_hash == sha256(&issuer.subject_raw)
        && single.issuer_key_hash == sha256(&issuer.public_key_bytes)
}

fn ocsp_matches_cert(
    response_der: &[u8],
    cert: &ParsedCertificate,
    issuer: &ParsedCertificate,
) -> bool {
    match parse_ocsp_response(response_der) {
        Ok(parsed) => parsed
            .singles
            .iter()
            .any(|s| ocsp_single_matches(s, cert, issuer)),
        Err(_) => false,
    }
}

/// Verify one OCSP response for `cert` issued by `issuer`:
/// successful status, SHA-256 CertID binding, issuer-or-delegated
/// signer (EKU OCSP Signing for delegates), signature, freshness
/// with required nextUpdate, `good` status, nonce binding.
pub fn verify_ocsp_response(
    response_der: &[u8],
    cert: &ParsedCertificate,
    issuer: &ParsedCertificate,
    now_unix: i64,
    expected_nonce: Option<&[u8]>,
) -> Result<(), PadesError> {
    let parsed = parse_ocsp_response(response_der)?;
    if parsed.response_status != 0 {
        return fail(
            "ocsp-status",
            format!(
                "OCSP responseStatus {} is not successful",
                parsed.response_status
            ),
        );
    }
    let single = parsed
        .singles
        .iter()
        .find(|s| s.serial == cert.serial)
        .ok_or(PadesError {
            code: "bad-ocsp",
            message: "OCSP response has no SingleResponse for this serial".to_string(),
        })?;
    if single.hash_algorithm_oid != SHA256_OID {
        return fail(
            "bad-ocsp",
            "OCSP CertID hash algorithm not in profile (SHA-256 only)",
        );
    }
    if single.issuer_name_hash != sha256(&issuer.subject_raw)
        || single.issuer_key_hash != sha256(&issuer.public_key_bytes)
    {
        return fail("bad-ocsp", "OCSP CertID does not bind this issuer");
    }
    // Signer: issuer itself, or delegated responder cert embedded
    // in the response and issued by this issuer with OCSP Signing.
    let responder_name = parsed.responder_name_raw.clone().ok_or(PadesError {
        code: "bad-ocsp",
        message: "OCSP response without responderID".to_string(),
    })?;
    let signer: ParsedCertificate = if responder_name == issuer.subject_raw {
        issuer.clone()
    } else {
        let mut found = None;
        for der in &parsed.embedded_certs {
            let candidate = parse_certificate(der)?;
            if candidate.subject_raw == responder_name {
                found = Some(candidate);
                break;
            }
        }
        let delegate = found.ok_or(PadesError {
            code: "bad-ocsp",
            message: "OCSP delegated responder certificate not embedded".to_string(),
        })?;
        if delegate.issuer_raw != issuer.subject_raw || !verify_cert_signature(&delegate, issuer) {
            return fail("bad-ocsp", "OCSP responder not issued by this issuer");
        }
        if now_unix < delegate.not_before || now_unix > delegate.not_after {
            return fail("expired", "OCSP responder certificate outside validity");
        }
        if delegate.is_ca == Some(true) {
            return fail("bad-ocsp", "OCSP responder must not be a CA certificate");
        }
        if !key_usage_permits(&delegate, 0) {
            return fail("bad-ocsp", "OCSP responder keyUsage lacks digitalSignature");
        }
        let eku_ok = delegate
            .ext_key_usage
            .as_ref()
            .map(|eku| eku.iter().any(|o| o == OCSP_SIGNING_EKU))
            .unwrap_or(false);
        if !eku_ok {
            return fail(
                "bad-ocsp",
                "OCSP delegated responder lacks EKU OCSP Signing",
            );
        }
        if !delegate.unknown_critical_extensions.is_empty() {
            return fail("bad-ocsp", "OCSP responder has unknown critical extension");
        }
        delegate
    };
    if !verify_cms_signature(
        &parsed.signature_algorithm_oid,
        parsed.signature_has_parameters,
        signature_digest(&parsed.signature_algorithm_oid),
        &parsed.tbs_raw,
        &parsed.signature_bytes,
        &signer,
    ) {
        return fail("bad-signature", "OCSP signature does not verify");
    }
    // Freshness: nextUpdate required, window must contain now,
    // producedAt must be sane relative to the window.
    let next = single.next_update.ok_or(PadesError {
        code: "stale-ocsp",
        message: "OCSP response without nextUpdate not in profile".to_string(),
    })?;
    if next <= single.this_update
        || now_unix < single.this_update
        || now_unix >= next
        || parsed.produced_at < single.this_update - 300
        || parsed.produced_at > now_unix + 300
    {
        return fail(
            "stale-ocsp",
            "OCSP response is not fresh at validation time",
        );
    }
    match (expected_nonce, &single.nonce) {
        (Some(expected), Some(actual)) if expected == actual.as_slice() => {}
        (Some(_), _) => return fail("bad-ocsp", "OCSP nonce mismatch"),
        (None, Some(_)) => return fail("bad-ocsp", "unexpected OCSP nonce"),
        (None, None) => {}
    }
    match single.status {
        OcspCertStatus::Good => Ok(()),
        OcspCertStatus::Revoked => fail("revoked", "OCSP status revoked"),
        OcspCertStatus::Unknown => fail("ocsp-unknown", "OCSP status unknown"),
    }
}

// ------------------------------------------------------------------ CMS chain+OCSP profile
/// Opt-in CMS profile with OCSP: pinning first, then chain + CRL
/// (per `chain`) + OCSP revocation for both signer certificates.
#[derive(Debug, Clone, Copy)]
pub struct CmsChainOcspPolicy<'a> {
    /// chain.
    pub chain: CmsChainPolicy<'a>,
    /// ocsp responses.
    pub ocsp_responses: &'a [Vec<u8>],
    /// require ocsp.
    pub require_ocsp: bool,
    /// expected nonce.
    pub expected_nonce: Option<&'a [u8]>,
}

/// Verify hybrid CMS under pinning + chain/CRL + OCSP profile.
#[allow(clippy::too_many_arguments)]
pub fn verify_hybrid_pades_cms_with_chain_ocsp(
    cms_der: &[u8],
    hash_algorithm: HashAlgorithm,
    byte_range_digest: &[u8],
    trusted_signer_spki_sha256: &[String],
    trusted_tsa_spki_sha256: &[String],
    now_unix: i64,
    policy: &CmsChainOcspPolicy<'_>,
) -> Result<Vec<VerifiedPadesSignerWithChain>, PadesError> {
    if policy.chain.trust_anchors.is_empty() {
        return fail(
            "bad-chain",
            "opt-in chain profile requires at least one trust anchor",
        );
    }
    let signers = verify_hybrid_pades_cms(
        cms_der,
        hash_algorithm,
        byte_range_digest,
        trusted_signer_spki_sha256,
        trusted_tsa_spki_sha256,
        now_unix,
    )?;
    let parts = parse_signed_data(cms_der, "bad-cms")?;
    let mut verified = Vec::with_capacity(signers.len());
    for signer in signers {
        let cert = parts
            .certificates
            .iter()
            .find(|c| c.spki_sha256() == signer.spki_sha256)
            .ok_or(PadesError {
                code: "untrusted-signer",
                message: "verified signer certificate not embedded in CMS".to_string(),
            })?;
        let chain = verify_certificate_chain_with_ocsp(
            &cert.raw,
            policy.chain.intermediates,
            policy.chain.trust_anchors,
            policy.chain.crls,
            now_unix,
            policy.chain.require_crl,
            policy.ocsp_responses,
            policy.require_ocsp,
            policy.expected_nonce,
        )?;
        verified.push(VerifiedPadesSignerWithChain { signer, chain });
    }
    Ok(verified)
}
