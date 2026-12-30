//! Strict CMS SignedData (RFC 5652) + ESSCertIDv2 (RFC 5035) +
//! RFC 3161 timestamp-token verification, for the PDF signature
//! `/Contents` blob. Built only on the strict DER reader in
//! [`crate::der`]: BER encodings that real-world parsers silently
//! accept (indefinite lengths, unsorted SET OF, non-minimal
//! INTEGERs, constructed strings, fractional GeneralizedTime)
//! are rejected here, because a signature container with two
//! valid encodings of one meaning is a shadow-attack surface.
//!
//! What this layer proves, given the caller's digest of the PDF
//! ByteRanges:
//! - exactly one signer, detached content, contentType and
//!   messageDigest signed attributes present exactly once and
//!   matching the encapsulated type and the supplied digest;
//! - signingCertificateV2 (required by the PDF profile) binds
//!   the signer certificate by hash, and that certificate is the
//!   one the SignerInfo `sid` names (issuer+serial, or SKI);
//! - the DER encoding to feed signature verification is the
//!   canonical SET OF re-tagging of signedAttrs — sound because
//!   the reader already proved the attributes are DER-sorted;
//! - an unsigned signatureTimeStampToken, when present, is a
//!   well-formed RFC 3161 token whose message imprint is the
//!   hash of this SignerInfo's signature value, with strict
//!   TSTInfo parsing (version, policy, serial, genTime,
//!   accuracy, ordering, nonce).
//!
//! What it deliberately does not do: verify the RSA/ECDSA/EdDSA
//! signature itself or build a certification path. It returns
//! the exact signed bytes, algorithm, signature and SPKI for
//! that layer, so the boundary is explicit instead of implied.
//! Weak digest algorithms (SHA-1, MD5) are rejected outright.
//!
//! Attribution: ROUT / Delplanche.

use alloc::vec::Vec;

use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

use crate::der::{self, Node, Time};

pub const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
pub const OID_SIGNED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 2];
pub const OID_CT_TST_INFO: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 1, 4];
const OID_ATTR_CONTENT_TYPE: &[u32] = &[1, 2, 840, 113549, 1, 9, 3];
const OID_ATTR_MESSAGE_DIGEST: &[u32] = &[1, 2, 840, 113549, 1, 9, 4];
const OID_ATTR_SIGNING_TIME: &[u32] = &[1, 2, 840, 113549, 1, 9, 5];
const OID_ATTR_SIGNING_CERT_V2: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 2, 47];
const OID_ATTR_TIMESTAMP_TOKEN: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 2, 14];
const OID_SHA256: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
const OID_SHA384: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
const OID_SHA512: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];
const OID_RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
const OID_RSASSA_PSS: &[u32] = &[1, 2, 840, 113549, 1, 1, 10];
const OID_ECDSA_SHA256: &[u32] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_ECDSA_SHA384: &[u32] = &[1, 2, 840, 10045, 4, 3, 3];
const OID_ECDSA_SHA512: &[u32] = &[1, 2, 840, 10045, 4, 3, 4];
const OID_ED25519: &[u32] = &[1, 3, 101, 112];
const OID_ED448: &[u32] = &[1, 3, 101, 113];
const OID_EXT_SKI: &[u32] = &[2, 5, 29, 14];

/// Bounds: a PDF signature container beyond these is rejected,
/// not truncated.
pub const MAX_CERTIFICATES: usize = 16;
pub const MAX_SIGNERS: usize = 8;
pub const MAX_ATTRIBUTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Der(der::Error),
    /// ContentInfo contentType is not signedData (or, for a
    /// timestamp token, the eContentType is not TSTInfo).
    WrongContentType,
    /// Schema violation: wrong field type/order/count.
    Malformed,
    /// Algorithm outside the accepted profile (incl. SHA-1/MD5).
    UnsupportedAlgorithm,
    /// Algorithm parameters violate the profile (e.g. ECDSA with
    /// parameters, PSS without parameters, digest params other
    /// than absent/NULL).
    BadAlgorithmParameters,
    /// Required signed attribute missing or duplicated.
    BadSignedAttributes,
    /// messageDigest attribute != supplied content digest.
    MessageDigestMismatch,
    /// contentType attribute != encapsulated content type.
    ContentTypeMismatch,
    /// ESSCertIDv2 hash does not match the signer certificate,
    /// or the sid names no certificate in the set.
    SignerCertificateMismatch,
    /// Timestamp token malformed or imprint mismatch.
    BadTimestampToken,
    /// Detached profile violated (eContent present for PDF, or
    /// absent for a timestamp token).
    ContentPresence,
    /// More certificates/signers/attributes than the bounds.
    TooMany,
}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Error::Der(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlg {
    pub fn output_len(&self) -> usize {
        match self {
            DigestAlg::Sha256 => 32,
            DigestAlg::Sha384 => 48,
            DigestAlg::Sha512 => 64,
        }
    }
    pub fn oid(&self) -> &'static [u32] {
        match self {
            DigestAlg::Sha256 => OID_SHA256,
            DigestAlg::Sha384 => OID_SHA384,
            DigestAlg::Sha512 => OID_SHA512,
        }
    }
    pub fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            DigestAlg::Sha256 => Sha256::digest(data).to_vec(),
            DigestAlg::Sha384 => Sha384::digest(data).to_vec(),
            DigestAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
    /// Hash of concatenated parts (PDF ByteRanges) without
    /// copying them together.
    pub fn hash_parts(&self, parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! go {
            ($h:ty) => {{
                let mut h = <$h>::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }};
        }
        match self {
            DigestAlg::Sha256 => go!(Sha256),
            DigestAlg::Sha384 => go!(Sha384),
            DigestAlg::Sha512 => go!(Sha512),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlg {
    RsaPkcs1v15,
    RsaPss { hash: DigestAlg, salt_len: u64 },
    Ecdsa(DigestAlg),
    Ed25519,
    Ed448,
}

/// Parsed X.509 certificate essentials. Full path validation is
/// a separate layer; this extracts exactly what CMS binding
/// needs, with the raw encoding kept for hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate<'a> {
    pub raw: &'a [u8],
    pub serial_content: &'a [u8],
    pub issuer_raw: &'a [u8],
    pub subject_raw: &'a [u8],
    pub spki_raw: &'a [u8],
    pub spki_alg: Vec<u32>,
    pub not_before: Time,
    pub not_after: Time,
    pub subject_key_id: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EssCertIdV2<'a> {
    pub hash_alg: DigestAlg,
    pub cert_hash: &'a [u8],
    /// (issuer GeneralNames raw, serial content) when present.
    pub issuer_serial: Option<(&'a [u8], &'a [u8])>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute<'a> {
    pub oid: Vec<u32>,
    pub values: Vec<Node<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerId<'a> {
    IssuerAndSerial {
        issuer_raw: &'a [u8],
        serial_content: &'a [u8],
    },
    SubjectKeyId(&'a [u8]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerInfo<'a> {
    pub version: u64,
    pub sid: SignerId<'a>,
    pub digest_alg: DigestAlg,
    pub signed_attrs: Option<Vec<Attribute<'a>>>,
    /// Raw content octets of the [0] signedAttrs (concatenated
    /// Attribute TLVs, DER-sorted — proven by the reader path).
    pub signed_attrs_content: Option<&'a [u8]>,
    pub signature_alg: SignatureAlg,
    pub signature: &'a [u8],
    pub unsigned_attrs: Vec<Attribute<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedData<'a> {
    pub version: u64,
    pub digest_algs: Vec<DigestAlg>,
    pub encap_content_type: Vec<u32>,
    /// eContent octet-string content when present (timestamp
    /// tokens); `None` for detached PDF signatures.
    pub econtent: Option<&'a [u8]>,
    pub certificates: Vec<Certificate<'a>>,
    pub signers: Vec<SignerInfo<'a>>,
}

/// RFC 3161 TSTInfo, strictly parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TstInfo<'a> {
    pub policy_oid: Vec<u32>,
    pub imprint_alg: DigestAlg,
    pub imprint_hash: &'a [u8],
    pub serial_content: &'a [u8],
    pub gen_time: Time,
    /// (seconds, millis, micros) accuracy components present.
    pub accuracy: Option<(Option<u64>, Option<u64>, Option<u64>)>,
    pub ordering: bool,
    pub nonce_content: Option<&'a [u8]>,
    pub tsa_present: bool,
}

fn expect_seq<'a>(node: &Node<'a>) -> Result<Vec<Node<'a>>, Error> {
    if !node.is_universal(der::TAG_SEQUENCE) || !node.constructed {
        return Err(Error::Malformed);
    }
    Ok(node.children()?)
}

fn parse_algorithm_id<'a>(node: &Node<'a>) -> Result<(Vec<u32>, Option<Node<'a>>), Error> {
    let parts = expect_seq(node)?;
    if parts.is_empty() || parts.len() > 2 || !parts[0].is_universal(der::TAG_OID) {
        return Err(Error::Malformed);
    }
    Ok((der::oid_arcs(parts[0].content)?, parts.get(1).copied()))
}

fn digest_alg_from_oid(oid: &[u32]) -> Result<DigestAlg, Error> {
    if oid == OID_SHA256 {
        Ok(DigestAlg::Sha256)
    } else if oid == OID_SHA384 {
        Ok(DigestAlg::Sha384)
    } else if oid == OID_SHA512 {
        Ok(DigestAlg::Sha512)
    } else {
        Err(Error::UnsupportedAlgorithm)
    }
}

fn check_absent_or_null(params: Option<Node<'_>>) -> Result<(), Error> {
    match params {
        None => Ok(()),
        Some(p) if p.is_universal(der::TAG_NULL) => Ok(()),
        _ => Err(Error::BadAlgorithmParameters),
    }
}

fn parse_digest_alg_id(node: &Node<'_>) -> Result<DigestAlg, Error> {
    let (oid, params) = parse_algorithm_id(node)?;
    let alg = digest_alg_from_oid(&oid)?;
    check_absent_or_null(params)?;
    Ok(alg)
}

fn parse_pss_params(params: Option<Node<'_>>) -> Result<(DigestAlg, u64), Error> {
    // RSASSA-PSS-params ::= SEQUENCE {
    //   hashAlgorithm [0] AlgorithmIdentifier DEFAULT sha1,
    //   maskGenAlgorithm [1] DEFAULT mgf1SHA1,
    //   saltLength [2] INTEGER DEFAULT 20,
    //   trailerField [3] INTEGER DEFAULT 1 }
    // DER: DEFAULT values must be omitted; SHA-1 defaults are
    // therefore rejected by requiring explicit strong fields.
    let node = params.ok_or(Error::BadAlgorithmParameters)?;
    let fields = expect_seq(&node)?;
    let mut hash = None;
    let mut salt_len = None;
    let mut seen = [false; 4];
    for f in &fields {
        if f.class != der::Class::Context || !f.constructed || f.tag > 3 {
            return Err(Error::BadAlgorithmParameters);
        }
        if seen[f.tag as usize] {
            return Err(Error::BadAlgorithmParameters);
        }
        seen[f.tag as usize] = true;
        let inner = der::parse_all(f.content, 1)?;
        if inner.len() != 1 {
            return Err(Error::BadAlgorithmParameters);
        }
        match f.tag {
            0 => hash = Some(parse_digest_alg_id(&inner[0])?),
            1 => {
                // MGF1 with the same digest: 1.2.840.113549.1.1.8
                let (oid, p) = parse_algorithm_id(&inner[0])?;
                if oid != [1, 2, 840, 113549, 1, 1, 8] {
                    return Err(Error::UnsupportedAlgorithm);
                }
                let mgf_hash = parse_digest_alg_id(&p.ok_or(Error::BadAlgorithmParameters)?)?;
                if Some(mgf_hash) != hash {
                    return Err(Error::BadAlgorithmParameters);
                }
            }
            2 => {
                salt_len = Some(der::integer_u64(&inner[0])?);
                if salt_len == Some(20) {
                    return Err(Error::BadAlgorithmParameters); // DEFAULT encoded
                }
            }
            _ => {
                // trailerField DEFAULT 1 must be omitted in DER.
                return Err(Error::BadAlgorithmParameters);
            }
        }
    }
    // Explicit hash + MGF + salt are required: the SHA-1/20-byte
    // defaults are not an accepted profile.
    match (hash, salt_len) {
        (Some(h), Some(s)) if seen[1] => Ok((h, s)),
        _ => Err(Error::BadAlgorithmParameters),
    }
}

fn parse_signature_alg_id(node: &Node<'_>) -> Result<SignatureAlg, Error> {
    let (oid, params) = parse_algorithm_id(node)?;
    if oid == OID_RSA_ENCRYPTION {
        check_absent_or_null(params)?;
        Ok(SignatureAlg::RsaPkcs1v15)
    } else if oid == OID_RSASSA_PSS {
        let (hash, salt_len) = parse_pss_params(params)?;
        Ok(SignatureAlg::RsaPss { hash, salt_len })
    } else if oid == OID_ECDSA_SHA256 || oid == OID_ECDSA_SHA384 || oid == OID_ECDSA_SHA512 {
        if params.is_some() {
            return Err(Error::BadAlgorithmParameters);
        }
        let d = if oid == OID_ECDSA_SHA256 {
            DigestAlg::Sha256
        } else if oid == OID_ECDSA_SHA384 {
            DigestAlg::Sha384
        } else {
            DigestAlg::Sha512
        };
        Ok(SignatureAlg::Ecdsa(d))
    } else if oid == OID_ED25519 {
        if params.is_some() {
            return Err(Error::BadAlgorithmParameters);
        }
        Ok(SignatureAlg::Ed25519)
    } else if oid == OID_ED448 {
        if params.is_some() {
            return Err(Error::BadAlgorithmParameters);
        }
        Ok(SignatureAlg::Ed448)
    } else {
        Err(Error::UnsupportedAlgorithm)
    }
}

fn parse_certificate<'a>(node: &Node<'a>) -> Result<Certificate<'a>, Error> {
    let parts = expect_seq(node)?;
    if parts.len() != 3 {
        return Err(Error::Malformed);
    }
    // signatureAlgorithm + signatureValue shape.
    let _ = parse_algorithm_id(&parts[1])?;
    if !parts[2].is_universal(der::TAG_BIT_STRING) || parts[2].content.is_empty() {
        return Err(Error::Malformed);
    }
    let tbs = expect_seq(&parts[0])?;
    let mut i = 0usize;
    if i < tbs.len() && tbs[i].is_context(0) {
        // version [0] EXPLICIT INTEGER 0..2
        let inner = der::parse_all(tbs[i].content, 1)?;
        if inner.len() != 1 || der::integer_u64(&inner[0])? > 2 {
            return Err(Error::Malformed);
        }
        i += 1;
    }
    // serial, signature, issuer, validity, subject, spki
    if tbs.len() < i + 6 {
        return Err(Error::Malformed);
    }
    let serial = &tbs[i];
    if !serial.is_universal(der::TAG_INTEGER) || serial.content.len() > 20 {
        return Err(Error::Malformed);
    }
    let _ = parse_algorithm_id(&tbs[i + 1])?;
    let issuer = &tbs[i + 2];
    let _ = expect_seq(issuer)?;
    let validity = expect_seq(&tbs[i + 3])?;
    if validity.len() != 2 {
        return Err(Error::Malformed);
    }
    let not_before = der::node_time(&validity[0])?;
    let not_after = der::node_time(&validity[1])?;
    if not_after < not_before {
        return Err(Error::Malformed);
    }
    let subject = &tbs[i + 4];
    let _ = expect_seq(subject)?;
    let spki = &tbs[i + 5];
    let spki_parts = expect_seq(spki)?;
    if spki_parts.len() != 2 || !spki_parts[1].is_universal(der::TAG_BIT_STRING) {
        return Err(Error::Malformed);
    }
    let (spki_alg, _) = parse_algorithm_id(&spki_parts[0])?;
    // Optional [1] issuerUID, [2] subjectUID, [3] extensions.
    let mut ski = None;
    for extra in &tbs[i + 6..] {
        if extra.class != der::Class::Context || !(1..=3).contains(&extra.tag) {
            return Err(Error::Malformed);
        }
        if extra.tag == 3 {
            let inner = der::parse_all(extra.content, 1)?;
            if inner.len() != 1 {
                return Err(Error::Malformed);
            }
            for ext in expect_seq(&inner[0])? {
                let ep = expect_seq(&ext)?;
                if ep.len() < 2 || ep.len() > 3 || !ep[0].is_universal(der::TAG_OID) {
                    return Err(Error::Malformed);
                }
                if der::oid_eq(&ep[0], OID_EXT_SKI) {
                    let value = &ep[ep.len() - 1];
                    if !value.is_universal(der::TAG_OCTET_STRING) {
                        return Err(Error::Malformed);
                    }
                    let inner2 = der::parse_one(value.content)?;
                    if !inner2.is_universal(der::TAG_OCTET_STRING) {
                        return Err(Error::Malformed);
                    }
                    ski = Some(inner2.content);
                }
            }
        }
    }
    Ok(Certificate {
        raw: node.full,
        serial_content: serial.content,
        issuer_raw: issuer.full,
        subject_raw: subject.full,
        spki_raw: spki.full,
        spki_alg,
        not_before,
        not_after,
        subject_key_id: ski,
    })
}

fn parse_attributes<'a>(content: &'a [u8]) -> Result<Vec<Attribute<'a>>, Error> {
    // IMPLICIT SET OF: content is the concatenated attributes and
    // must already be in DER SET order.
    der::check_set_order(content)?;
    let nodes = der::parse_all(content, 1)?;
    if nodes.len() > MAX_ATTRIBUTES {
        return Err(Error::TooMany);
    }
    let mut out: Vec<Attribute<'a>> = Vec::new();
    for n in &nodes {
        let parts = expect_seq(n)?;
        if parts.len() != 2 || !parts[0].is_universal(der::TAG_OID) {
            return Err(Error::Malformed);
        }
        if !parts[1].is_universal(der::TAG_SET) {
            return Err(Error::Malformed);
        }
        let values = parts[1].children()?;
        if values.is_empty() {
            return Err(Error::Malformed);
        }
        let oid = der::oid_arcs(parts[0].content)?;
        if out.iter().any(|a: &Attribute<'a>| a.oid == oid) {
            return Err(Error::BadSignedAttributes);
        }
        out.push(Attribute { oid, values });
    }
    Ok(out)
}

fn parse_signer_info<'a>(node: &Node<'a>) -> Result<SignerInfo<'a>, Error> {
    let parts = expect_seq(node)?;
    if parts.len() < 5 || parts.len() > 7 {
        return Err(Error::Malformed);
    }
    let version = der::integer_u64(&parts[0])?;
    let sid = if version == 1 {
        let s = expect_seq(&parts[1])?;
        if s.len() != 2 || !s[1].is_universal(der::TAG_INTEGER) {
            return Err(Error::Malformed);
        }
        let _ = expect_seq(&s[0])?;
        SignerId::IssuerAndSerial {
            issuer_raw: s[0].full,
            serial_content: s[1].content,
        }
    } else if version == 3 {
        if !parts[1].is_context(0) || parts[1].constructed {
            return Err(Error::Malformed);
        }
        SignerId::SubjectKeyId(parts[1].content)
    } else {
        return Err(Error::Malformed);
    };
    let digest_alg = parse_digest_alg_id(&parts[2])?;
    let mut idx = 3usize;
    let (signed_attrs, signed_attrs_content) = if idx < parts.len() && parts[idx].is_context(0) {
        if !parts[idx].constructed {
            return Err(Error::Malformed);
        }
        let attrs = parse_attributes(parts[idx].content)?;
        let content = parts[idx].content;
        idx += 1;
        (Some(attrs), Some(content))
    } else {
        (None, None)
    };
    if parts.len() < idx + 2 {
        return Err(Error::Malformed);
    }
    let signature_alg = parse_signature_alg_id(&parts[idx])?;
    idx += 1;
    if !parts[idx].is_universal(der::TAG_OCTET_STRING) || parts[idx].content.is_empty() {
        return Err(Error::Malformed);
    }
    let signature = parts[idx].content;
    idx += 1;
    let unsigned_attrs = if idx < parts.len() {
        if !parts[idx].is_context(1) || !parts[idx].constructed {
            return Err(Error::Malformed);
        }
        let attrs = parse_attributes(parts[idx].content)?;
        idx += 1;
        attrs
    } else {
        Vec::new()
    };
    if idx != parts.len() {
        return Err(Error::Malformed);
    }
    Ok(SignerInfo {
        version,
        sid,
        digest_alg,
        signed_attrs,
        signed_attrs_content,
        signature_alg,
        signature,
        unsigned_attrs,
    })
}

/// Parse a CMS ContentInfo carrying SignedData. Strict DER via
/// [`der::parse_one`]: trailing bytes after the ContentInfo are
/// rejected, which matters for zero-padded PDF `/Contents` —
/// callers must pass the exact DER length, not the padded slot.
pub fn parse_signed_data<'a>(input: &'a [u8]) -> Result<SignedData<'a>, Error> {
    let top = der::parse_one(input)?;
    let parts = expect_seq(&top)?;
    if parts.len() != 2 || !der::oid_eq(&parts[0], OID_SIGNED_DATA) {
        return Err(Error::WrongContentType);
    }
    if !parts[1].is_context(0) || !parts[1].constructed {
        return Err(Error::Malformed);
    }
    let inner = der::parse_all(parts[1].content, 1)?;
    if inner.len() != 1 {
        return Err(Error::Malformed);
    }
    let sd = expect_seq(&inner[0])?;
    if sd.len() < 4 || sd.len() > 6 {
        return Err(Error::Malformed);
    }
    let version = der::integer_u64(&sd[0])?;
    if version != 1 && version != 3 {
        return Err(Error::Malformed);
    }
    if !sd[1].is_universal(der::TAG_SET) {
        return Err(Error::Malformed);
    }
    let mut digest_algs = Vec::new();
    for a in sd[1].children()? {
        let alg = parse_digest_alg_id(&a)?;
        if digest_algs.contains(&alg) {
            return Err(Error::Malformed);
        }
        digest_algs.push(alg);
    }
    if digest_algs.is_empty() {
        return Err(Error::Malformed);
    }
    let encap = expect_seq(&sd[2])?;
    if encap.is_empty() || encap.len() > 2 || !encap[0].is_universal(der::TAG_OID) {
        return Err(Error::Malformed);
    }
    let encap_content_type = der::oid_arcs(encap[0].content)?;
    let econtent = if encap.len() == 2 {
        if !encap[1].is_context(0) || !encap[1].constructed {
            return Err(Error::Malformed);
        }
        let inner2 = der::parse_all(encap[1].content, 1)?;
        if inner2.len() != 1 || !inner2[0].is_universal(der::TAG_OCTET_STRING) {
            return Err(Error::Malformed);
        }
        Some(inner2[0].content)
    } else {
        None
    };
    let mut idx = 3usize;
    let mut certificates = Vec::new();
    if idx < sd.len() && sd[idx].is_context(0) {
        // CertificateSet [0] IMPLICIT: concatenated certificates
        // (attribute certificates [2] are rejected by the
        // certificate parser's SEQUENCE expectation).
        for cert_node in der::parse_all(sd[idx].content, 1)? {
            if certificates.len() >= MAX_CERTIFICATES {
                return Err(Error::TooMany);
            }
            certificates.push(parse_certificate(&cert_node)?);
        }
        idx += 1;
    }
    if idx < sd.len() && sd[idx].is_context(1) {
        // CRLs: revocation is a separate layer; presence in this
        // profile is rejected rather than ignored.
        return Err(Error::Malformed);
    }
    if idx >= sd.len() || !sd[idx].is_universal(der::TAG_SET) {
        return Err(Error::Malformed);
    }
    let signer_nodes = sd[idx].children()?;
    if signer_nodes.is_empty() || signer_nodes.len() > MAX_SIGNERS {
        return Err(Error::TooMany);
    }
    let mut signers = Vec::new();
    for s in &signer_nodes {
        signers.push(parse_signer_info(s)?);
    }
    idx += 1;
    if idx != sd.len() {
        return Err(Error::Malformed);
    }
    for s in &signers {
        if !digest_algs.contains(&s.digest_alg) {
            return Err(Error::Malformed);
        }
        if s.version == 3 && version != 3 {
            return Err(Error::Malformed);
        }
    }
    Ok(SignedData {
        version,
        digest_algs,
        encap_content_type,
        econtent,
        certificates,
        signers,
    })
}

/// DER length encoding (shortest form). Pure; Kani-checked
/// against [`der::decode_length`] roundtrip bounds.
pub fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    out.push(0x80 | (bytes.len() - first) as u8);
    out.extend_from_slice(&bytes[first..]);
}

/// The exact bytes signature verification must run over when
/// signedAttrs are present: SET OF tag + length + the attribute
/// encodings verbatim (RFC 5652 §5.4). Sound only because the
/// attributes were proven DER-sorted during parsing.
pub fn signed_attrs_der(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(0x31);
    encode_der_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn find_attr<'x, 'a>(attrs: &'x [Attribute<'a>], oid: &[u32]) -> Option<&'x Attribute<'a>> {
    attrs.iter().find(|a| a.oid.as_slice() == oid)
}

fn parse_ess_cert_id_v2<'a>(node: &Node<'a>) -> Result<EssCertIdV2<'a>, Error> {
    let parts = expect_seq(node)?;
    if parts.is_empty() || parts.len() > 3 {
        return Err(Error::Malformed);
    }
    let mut idx = 0usize;
    let hash_alg = if parts[0].is_universal(der::TAG_SEQUENCE) {
        let alg = parse_digest_alg_id(&parts[0])?;
        if alg == DigestAlg::Sha256 {
            // DEFAULT id-sha256 must be omitted in DER.
            return Err(Error::Malformed);
        }
        idx = 1;
        alg
    } else {
        DigestAlg::Sha256
    };
    if idx >= parts.len() || !parts[idx].is_universal(der::TAG_OCTET_STRING) {
        return Err(Error::Malformed);
    }
    let cert_hash = parts[idx].content;
    if cert_hash.len() != hash_alg.output_len() {
        return Err(Error::Malformed);
    }
    idx += 1;
    let issuer_serial = if idx < parts.len() {
        let is = expect_seq(&parts[idx])?;
        if is.len() != 2 || !is[1].is_universal(der::TAG_INTEGER) {
            return Err(Error::Malformed);
        }
        let _ = expect_seq(&is[0])?; // GeneralNames
        idx += 1;
        Some((is[0].full, is[1].content))
    } else {
        None
    };
    if idx != parts.len() {
        return Err(Error::Malformed);
    }
    Ok(EssCertIdV2 {
        hash_alg,
        cert_hash,
        issuer_serial,
    })
}

/// Parse signingCertificateV2 attribute value; returns the first
/// (signer) ESSCertIDv2. Additional certs are chain references
/// and are parsed for shape but not bound here.
pub fn parse_signing_certificate_v2<'a>(node: &Node<'a>) -> Result<EssCertIdV2<'a>, Error> {
    let parts = expect_seq(node)?;
    if parts.is_empty() || parts.len() > 2 {
        return Err(Error::Malformed);
    }
    let certs = expect_seq(&parts[0])?;
    if certs.is_empty() || certs.len() > MAX_CERTIFICATES {
        return Err(Error::Malformed);
    }
    let mut first = None;
    for c in &certs {
        let ess = parse_ess_cert_id_v2(c)?;
        if first.is_none() {
            first = Some(ess);
        }
    }
    if parts.len() == 2 {
        let _ = expect_seq(&parts[1])?; // policies, shape only
    }
    Ok(first.unwrap())
}

/// Strict RFC 3161 TSTInfo parse.
pub fn parse_tst_info<'a>(input: &'a [u8]) -> Result<TstInfo<'a>, Error> {
    let top = der::parse_one(input)?;
    let parts = expect_seq(&top)?;
    if parts.len() < 5 || parts.len() > 10 {
        return Err(Error::BadTimestampToken);
    }
    if der::integer_u64(&parts[0])? != 1 {
        return Err(Error::BadTimestampToken);
    }
    if !parts[1].is_universal(der::TAG_OID) {
        return Err(Error::BadTimestampToken);
    }
    let policy_oid = der::oid_arcs(parts[1].content)?;
    let imprint = expect_seq(&parts[2])?;
    if imprint.len() != 2 || !imprint[1].is_universal(der::TAG_OCTET_STRING) {
        return Err(Error::BadTimestampToken);
    }
    let imprint_alg = parse_digest_alg_id(&imprint[0])?;
    if imprint[1].content.len() != imprint_alg.output_len() {
        return Err(Error::BadTimestampToken);
    }
    if !parts[3].is_universal(der::TAG_INTEGER) || parts[3].content.is_empty() {
        return Err(Error::BadTimestampToken);
    }
    // Serial must be positive (RFC 3161: INTEGER, up to 160 bits
    // recommended); a leading zero byte is the sign pad.
    if parts[3].content[0] & 0x80 != 0 || parts[3].content.len() > 21 {
        return Err(Error::BadTimestampToken);
    }
    if !parts[4].is_universal(der::TAG_GENERALIZED_TIME) {
        return Err(Error::BadTimestampToken);
    }
    let gen_time = der::parse_generalized_time(parts[4].content)?;
    let mut accuracy = None;
    let mut ordering = false;
    let mut nonce_content = None;
    let mut tsa_present = false;
    let mut idx = 5usize;
    // Optional fields in fixed order: accuracy, ordering, nonce,
    // tsa [0], extensions [1]. Anything out of order is rejected
    // by the tag checks below as the cursor advances.
    if idx < parts.len() && parts[idx].is_universal(der::TAG_SEQUENCE) {
        let acc = expect_seq(&parts[idx])?;
        if acc.len() > 3 {
            return Err(Error::BadTimestampToken);
        }
        let (mut secs, mut millis, mut micros) = (None, None, None);
        for f in &acc {
            if f.is_universal(der::TAG_INTEGER) {
                if secs.is_some() {
                    return Err(Error::BadTimestampToken);
                }
                secs = Some(der::integer_u64(f)?);
            } else if f.is_context(0) || f.is_context(1) {
                // IMPLICIT INTEGER 1..999.
                if f.constructed || f.content.is_empty() || f.content.len() > 2 {
                    return Err(Error::BadTimestampToken);
                }
                der::check_integer(f.content)?;
                let mut v: u64 = 0;
                for &b in f.content {
                    v = (v << 8) | b as u64;
                }
                if !(1..=999).contains(&v) {
                    return Err(Error::BadTimestampToken);
                }
                if f.tag == 0 {
                    millis = Some(v);
                } else {
                    micros = Some(v);
                }
            } else {
                return Err(Error::BadTimestampToken);
            }
        }
        accuracy = Some((secs, millis, micros));
        idx += 1;
    }
    if idx < parts.len() && parts[idx].is_universal(der::TAG_BOOLEAN) {
        // DEFAULT FALSE: DER requires omission when false.
        if parts[idx].content != [0xff] {
            return Err(Error::BadTimestampToken);
        }
        ordering = true;
        idx += 1;
    }
    if idx < parts.len() && parts[idx].is_universal(der::TAG_INTEGER) {
        nonce_content = Some(parts[idx].content);
        idx += 1;
    }
    if idx < parts.len() && parts[idx].is_context(0) {
        // tsa [0] EXPLICIT GeneralName: exactly one name, tag
        // 0..=8.
        let inner = der::parse_all(parts[idx].content, 1)?;
        if inner.len() != 1 || inner[0].class != der::Class::Context || inner[0].tag > 8 {
            return Err(Error::BadTimestampToken);
        }
        tsa_present = true;
        idx += 1;
    }
    if idx < parts.len() && parts[idx].is_context(1) {
        idx += 1; // extensions [1] IMPLICIT, shape-validated by DER reader
    }
    if idx != parts.len() {
        return Err(Error::BadTimestampToken);
    }
    Ok(TstInfo {
        policy_oid,
        imprint_alg,
        imprint_hash: imprint[1].content,
        serial_content: parts[3].content,
        gen_time,
        accuracy,
        ordering,
        nonce_content,
        tsa_present,
    })
}

/// What a verified detached CMS signature hands to the crypto
/// layer: exact signed bytes, algorithm, signature, signer SPKI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<'a> {
    pub signer_cert_index: usize,
    pub digest_alg: DigestAlg,
    pub signed_bytes: Vec<u8>,
    pub signature_alg: SignatureAlg,
    pub signature: &'a [u8],
    pub spki_raw: &'a [u8],
    pub signing_time: Option<Time>,
    pub timestamp: Option<TstInfo<'a>>,
}

fn signer_cert_index(sd: &SignedData<'_>, signer: &SignerInfo<'_>) -> Result<usize, Error> {
    let mut found = None;
    for (i, cert) in sd.certificates.iter().enumerate() {
        let matches = match &signer.sid {
            SignerId::IssuerAndSerial {
                issuer_raw,
                serial_content,
            } => cert.issuer_raw == *issuer_raw && cert.serial_content == *serial_content,
            SignerId::SubjectKeyId(ski) => cert.subject_key_id == Some(*ski),
        };
        if matches {
            if found.is_some() {
                return Err(Error::SignerCertificateMismatch);
            }
            found = Some(i);
        }
    }
    found.ok_or(Error::SignerCertificateMismatch)
}

/// Verify the detached PDF-signature profile: exactly one
/// signer, no eContent, signedAttrs with contentType +
/// messageDigest + signingCertificateV2, digest binding to
/// `content_digest` (caller hashes the ByteRanges with
/// `signers[0].digest_alg`), ESS binding to the signer cert,
/// and RFC 3161 imprint binding when a timestamp token rides in
/// unsignedAttrs. Signature cryptography and path validation
/// remain the caller's layer, fed by [`Verified`].
pub fn verify_detached<'a>(
    sd: &SignedData<'a>,
    content_digest: &[u8],
) -> Result<Verified<'a>, Error> {
    if sd.econtent.is_some() {
        return Err(Error::ContentPresence);
    }
    if sd.signers.len() != 1 {
        return Err(Error::Malformed);
    }
    let signer = &sd.signers[0];
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or(Error::BadSignedAttributes)?;
    // contentType == encap type, exactly one value.
    let ct = find_attr(attrs, OID_ATTR_CONTENT_TYPE).ok_or(Error::BadSignedAttributes)?;
    if ct.values.len() != 1 || !der::oid_eq(&ct.values[0], &sd.encap_content_type) {
        return Err(Error::ContentTypeMismatch);
    }
    // messageDigest == supplied digest (constant-time compare;
    // the digest is not secret, but uniform handling costs
    // nothing and avoids a data-dependent early exit habit).
    let md = find_attr(attrs, OID_ATTR_MESSAGE_DIGEST).ok_or(Error::BadSignedAttributes)?;
    if md.values.len() != 1 || !md.values[0].is_universal(der::TAG_OCTET_STRING) {
        return Err(Error::BadSignedAttributes);
    }
    let claimed = md.values[0].content;
    if claimed.len() != signer.digest_alg.output_len()
        || content_digest.len() != claimed.len()
        || claimed.ct_eq(content_digest).unwrap_u8() != 1
    {
        return Err(Error::MessageDigestMismatch);
    }
    // signingTime, when present, is a single UTCTime/
    // GeneralizedTime value.
    let signing_time = match find_attr(attrs, OID_ATTR_SIGNING_TIME) {
        Some(a) => {
            if a.values.len() != 1 {
                return Err(Error::BadSignedAttributes);
            }
            Some(der::node_time(&a.values[0])?)
        }
        None => None,
    };
    // ESSCertIDv2 binding to the sid-named certificate.
    let ess_attr = find_attr(attrs, OID_ATTR_SIGNING_CERT_V2).ok_or(Error::BadSignedAttributes)?;
    if ess_attr.values.len() != 1 {
        return Err(Error::BadSignedAttributes);
    }
    let ess = parse_signing_certificate_v2(&ess_attr.values[0])?;
    let cert_index = signer_cert_index(sd, signer)?;
    let cert = &sd.certificates[cert_index];
    let cert_hash = ess.hash_alg.hash(cert.raw);
    if ess.cert_hash.ct_eq(&cert_hash).unwrap_u8() != 1 {
        return Err(Error::SignerCertificateMismatch);
    }
    if let Some((issuer_names, serial)) = ess.issuer_serial {
        // IssuerSerial serial must be the signer cert serial; the
        // GeneralNames issuer is shape-checked in the parser.
        let _ = issuer_names;
        if serial != cert.serial_content {
            return Err(Error::SignerCertificateMismatch);
        }
    }
    // Optional RFC 3161 signature timestamp.
    let timestamp = match find_attr(&signer.unsigned_attrs, OID_ATTR_TIMESTAMP_TOKEN) {
        Some(a) => {
            if a.values.len() != 1 {
                return Err(Error::BadTimestampToken);
            }
            Some(verify_timestamp_token(a.values[0].full, signer.signature)?)
        }
        None => None,
    };
    Ok(Verified {
        signer_cert_index: cert_index,
        digest_alg: signer.digest_alg,
        signed_bytes: signed_attrs_der(signer.signed_attrs_content.unwrap()),
        signature_alg: signer.signature_alg,
        signature: signer.signature,
        spki_raw: cert.spki_raw,
        signing_time,
        timestamp,
    })
}

/// Verify a TimeStampToken (ContentInfo of SignedData with
/// eContentType id-ct-TSTInfo) against the signature value it
/// timestamps: imprint must equal hash(signature). The token's
/// own signer gets the same ESSCertIDv2 binding when present;
/// its messageDigest must match the eContent hash. Returns the
/// parsed TSTInfo.
pub fn verify_timestamp_token<'a>(
    token_der: &'a [u8],
    signature_value: &[u8],
) -> Result<TstInfo<'a>, Error> {
    let sd = parse_signed_data(token_der).map_err(|_| Error::BadTimestampToken)?;
    if sd.encap_content_type.as_slice() != OID_CT_TST_INFO {
        return Err(Error::BadTimestampToken);
    }
    let econtent = sd.econtent.ok_or(Error::BadTimestampToken)?;
    if sd.signers.len() != 1 {
        return Err(Error::BadTimestampToken);
    }
    let tst = parse_tst_info(econtent)?;
    let imprint = tst.imprint_alg.hash(signature_value);
    if tst.imprint_hash.ct_eq(&imprint).unwrap_u8() != 1 {
        return Err(Error::BadTimestampToken);
    }
    // Token signer: messageDigest over eContent, contentType
    // TSTInfo, ESS binding when the attribute is present.
    let signer = &sd.signers[0];
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or(Error::BadTimestampToken)?;
    let ct = find_attr(attrs, OID_ATTR_CONTENT_TYPE).ok_or(Error::BadTimestampToken)?;
    if ct.values.len() != 1 || !der::oid_eq(&ct.values[0], OID_CT_TST_INFO) {
        return Err(Error::BadTimestampToken);
    }
    let md = find_attr(attrs, OID_ATTR_MESSAGE_DIGEST).ok_or(Error::BadTimestampToken)?;
    if md.values.len() != 1 || !md.values[0].is_universal(der::TAG_OCTET_STRING) {
        return Err(Error::BadTimestampToken);
    }
    let ehash = signer.digest_alg.hash(econtent);
    if md.values[0].content.ct_eq(&ehash).unwrap_u8() != 1 {
        return Err(Error::BadTimestampToken);
    }
    if let Some(ess_attr) = find_attr(attrs, OID_ATTR_SIGNING_CERT_V2) {
        if ess_attr.values.len() != 1 {
            return Err(Error::BadTimestampToken);
        }
        let ess = parse_signing_certificate_v2(&ess_attr.values[0])?;
        let cert_index = signer_cert_index(&sd, signer)?;
        let cert_hash = ess.hash_alg.hash(sd.certificates[cert_index].raw);
        if ess.cert_hash.ct_eq(&cert_hash).unwrap_u8() != 1 {
            return Err(Error::BadTimestampToken);
        }
    }
    Ok(tst)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    // Minimal DER encoder for fixtures (test-only).
    pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        encode_der_length(content.len(), &mut out);
        out.extend_from_slice(content);
        out
    }
    pub(crate) fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    pub(crate) fn set_of(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
        parts.sort();
        tlv(0x31, &parts.concat())
    }
    pub(crate) fn oid(arcs: &[u32]) -> Vec<u8> {
        let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut stack = vec![(arc & 0x7f) as u8];
            let mut v = arc >> 7;
            while v > 0 {
                stack.push(((v & 0x7f) as u8) | 0x80);
                v >>= 7;
            }
            content.extend(stack.iter().rev());
        }
        tlv(0x06, &content)
    }
    pub(crate) fn int(v: u64) -> Vec<u8> {
        let mut bytes = v.to_be_bytes().to_vec();
        while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
            bytes.remove(0);
        }
        tlv(0x02, &bytes)
    }
    pub(crate) fn octet(data: &[u8]) -> Vec<u8> {
        tlv(0x04, data)
    }
    pub(crate) fn alg_id(oid_arcs: &[u32], null_params: bool) -> Vec<u8> {
        if null_params {
            seq(&[oid(oid_arcs), tlv(0x05, &[])])
        } else {
            seq(&[oid(oid_arcs)])
        }
    }
    pub(crate) fn name(cn: &str) -> Vec<u8> {
        // Name ::= SEQUENCE OF SET OF SEQUENCE { OID 2.5.4.3, UTF8 }
        seq(&[set_of(vec![seq(&[
            oid(&[2, 5, 4, 3]),
            tlv(0x0c, cn.as_bytes()),
        ])])])
    }
    pub(crate) fn cert(serial: u64, issuer: &str, subject: &str) -> Vec<u8> {
        let spki = seq(&[
            alg_id(OID_ED25519, false),
            tlv(0x03, &[&[0u8][..], &[0x42u8; 32][..]].concat()),
        ]);
        let tbs = seq(&[
            tlv(0xa0, &int(2)),
            int(serial),
            alg_id(OID_ED25519, false),
            name(issuer),
            seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")]),
            name(subject),
            spki,
        ]);
        seq(&[
            tbs,
            alg_id(OID_ED25519, false),
            tlv(0x03, &[&[0u8][..], &[0x07u8; 64][..]].concat()),
        ])
    }
    fn attr(oid_arcs: &[u32], values: Vec<Vec<u8>>) -> Vec<u8> {
        seq(&[oid(oid_arcs), set_of(values)])
    }

    pub(crate) struct Fixture {
        pub der: Vec<u8>,
        pub content_digest: Vec<u8>,
        pub signature: Vec<u8>,
    }

    /// Build a detached CMS with ESSCertIDv2 (SHA-384, explicit)
    /// and an RFC 3161 timestamp token in unsignedAttrs.
    pub(crate) fn build_cms(tamper: &str) -> Fixture {
        let signer_cert = cert(7, "ROUT CA", "ROUT Signer");
        let content_digest = DigestAlg::Sha256.hash(b"signed byte ranges");
        let signature = vec![0x5au8; 64];
        // --- timestamp token ---
        let tsa_cert = cert(9, "ROUT CA", "ROUT TSA");
        let imprint = DigestAlg::Sha256.hash(&signature);
        let tst = seq(&[
            int(1),
            oid(&[1, 2, 3, 4]),
            seq(&[alg_id(OID_SHA256, true), octet(&imprint)]),
            int(42),
            tlv(0x18, b"20261230010742Z"),
            seq(&[int(1), tlv(0x80, &[0x01, 0xf4])]), // accuracy 1s + 500ms
            tlv(0x01, &[0xff]),                       // ordering true
            int(12345),                               // nonce
        ]);
        let tst_digest = DigestAlg::Sha256.hash(&tst);
        let tsa_ess = seq(&[seq(&[seq(&[octet(&DigestAlg::Sha256.hash(&tsa_cert))])])]);
        let tsa_attrs = vec![
            attr(OID_ATTR_CONTENT_TYPE, vec![oid(OID_CT_TST_INFO)]),
            attr(OID_ATTR_MESSAGE_DIGEST, vec![octet(&tst_digest)]),
            attr(OID_ATTR_SIGNING_CERT_V2, vec![tsa_ess]),
        ];
        let mut tsa_attrs_sorted = tsa_attrs.clone();
        tsa_attrs_sorted.sort();
        let tsa_signer = seq(&[
            int(1),
            seq(&[name("ROUT CA"), int(9)]),
            alg_id(OID_SHA256, true),
            tlv(0xa0, &tsa_attrs_sorted.concat()),
            alg_id(OID_ED25519, false),
            octet(&[0x11u8; 64]),
        ]);
        let token = seq(&[
            oid(OID_SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    int(3),
                    set_of(vec![alg_id(OID_SHA256, true)]),
                    seq(&[oid(OID_CT_TST_INFO), tlv(0xa0, &octet(&tst))]),
                    tlv(0xa0, &tsa_cert),
                    set_of(vec![tsa_signer]),
                ]),
            ),
        ]);
        // --- outer signer ---
        let ess_hash_alg = if tamper == "ess-default-encoded" {
            DigestAlg::Sha256
        } else {
            DigestAlg::Sha384
        };
        let ess = if tamper == "ess-default-encoded" {
            seq(&[seq(&[seq(&[
                alg_id(OID_SHA256, true),
                octet(&DigestAlg::Sha256.hash(&signer_cert)),
            ])])])
        } else {
            seq(&[seq(&[seq(&[
                alg_id(OID_SHA384, true),
                octet(&ess_hash_alg.hash(&signer_cert)),
                seq(&[seq(&[tlv(0x82, b"ca.example")]), int(7)]),
            ])])])
        };
        let claimed_digest = if tamper == "digest" {
            DigestAlg::Sha256.hash(b"other content")
        } else {
            content_digest.clone()
        };
        let mut attrs = [
            attr(OID_ATTR_CONTENT_TYPE, vec![oid(OID_DATA)]),
            attr(OID_ATTR_MESSAGE_DIGEST, vec![octet(&claimed_digest)]),
            attr(OID_ATTR_SIGNING_TIME, vec![tlv(0x17, b"261230010742Z")]),
            attr(OID_ATTR_SIGNING_CERT_V2, vec![ess]),
        ];
        if tamper != "unsorted-attrs" {
            attrs.sort();
        } else {
            attrs.reverse();
        }
        let unsigned = tlv(
            0xa1,
            &[attr(OID_ATTR_TIMESTAMP_TOKEN, vec![token])].concat(),
        );
        let signer = seq(&[
            int(1),
            seq(&[name("ROUT CA"), int(if tamper == "sid" { 8 } else { 7 })]),
            alg_id(OID_SHA256, true),
            tlv(0xa0, &attrs.concat()),
            alg_id(OID_ED25519, false),
            octet(&signature),
            unsigned,
        ]);
        let der = seq(&[
            oid(OID_SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    int(1),
                    set_of(vec![alg_id(OID_SHA256, true)]),
                    seq(&[oid(OID_DATA)]),
                    tlv(0xa0, &signer_cert),
                    set_of(vec![signer]),
                ]),
            ),
        ]);
        Fixture {
            der,
            content_digest,
            signature,
        }
    }

    #[test]
    fn detached_cms_with_ess_and_timestamp_verifies() {
        let f = build_cms("");
        let sd = parse_signed_data(&f.der).unwrap();
        assert_eq!(sd.certificates.len(), 1);
        assert_eq!(sd.signers.len(), 1);
        let v = verify_detached(&sd, &f.content_digest).unwrap();
        assert_eq!(v.signer_cert_index, 0);
        assert_eq!(v.signature, f.signature.as_slice());
        assert_eq!(v.signed_bytes[0], 0x31);
        assert!(v.signing_time.is_some());
        let ts = v.timestamp.unwrap();
        assert_eq!(ts.policy_oid, vec![1, 2, 3, 4]);
        assert_eq!(ts.gen_time.unix_seconds, 1_798_592_862);
        assert_eq!(ts.accuracy, Some((Some(1), Some(500), None)));
        assert!(ts.ordering);
    }

    #[test]
    fn tamper_classes_rejected() {
        for (tamper, expect) in [
            ("digest", Error::MessageDigestMismatch),
            ("sid", Error::SignerCertificateMismatch),
        ] {
            let f = build_cms(tamper);
            let sd = parse_signed_data(&f.der).unwrap();
            assert_eq!(
                verify_detached(&sd, &f.content_digest),
                Err(expect),
                "{tamper}"
            );
        }
        // Unsorted signedAttrs: DER reader rejects at parse.
        let f = build_cms("unsorted-attrs");
        assert!(parse_signed_data(&f.der).is_err());
        // ESSCertIDv2 with DEFAULT hashAlgorithm encoded: strict
        // DER profile rejects.
        let f = build_cms("ess-default-encoded");
        let sd = parse_signed_data(&f.der).unwrap();
        assert!(verify_detached(&sd, &f.content_digest).is_err());
        // Trailing padding after ContentInfo (PDF /Contents slot
        // zero-padding passed verbatim) is rejected: caller must
        // pass exact DER length.
        let mut padded = build_cms("").der;
        padded.extend_from_slice(&[0u8; 16]);
        assert!(parse_signed_data(&padded).is_err());
    }

    #[test]
    fn weak_digest_and_bad_pss_rejected() {
        // SHA-1 digestAlgorithm in SignerInfo position is caught
        // by parse_digest_alg_id; exercise via algorithm parser
        // through a mutated fixture is complex, so test the
        // primitives directly.
        assert_eq!(
            digest_alg_from_oid(&[1, 3, 14, 3, 2, 26]),
            Err(Error::UnsupportedAlgorithm)
        );
        // PSS params with explicit SHA-256/MGF1-SHA256/salt 32.
        let pss = seq(&[
            tlv(0xa0, &alg_id(OID_SHA256, true)),
            tlv(
                0xa1,
                &seq(&[oid(&[1, 2, 840, 113549, 1, 1, 8]), alg_id(OID_SHA256, true)]),
            ),
            tlv(0xa2, &int(32)),
        ]);
        let node = der::parse_one(&pss).unwrap();
        assert_eq!(parse_pss_params(Some(node)), Ok((DigestAlg::Sha256, 32)));
        // Absent PSS params (SHA-1 defaults) rejected.
        assert_eq!(parse_pss_params(None), Err(Error::BadAlgorithmParameters));
    }

    #[test]
    fn tst_info_strictness() {
        let good = seq(&[
            int(1),
            oid(&[1, 2, 3]),
            seq(&[alg_id(OID_SHA512, false), octet(&[0u8; 64])]),
            int(1),
            tlv(0x18, b"20261230010742Z"),
        ]);
        assert!(parse_tst_info(&good).is_ok());
        // ordering FALSE encoded (DEFAULT) is non-DER.
        let bad = seq(&[
            int(1),
            oid(&[1, 2, 3]),
            seq(&[alg_id(OID_SHA512, false), octet(&[0u8; 64])]),
            int(1),
            tlv(0x18, b"20261230010742Z"),
            tlv(0x01, &[0x00]),
        ]);
        assert!(parse_tst_info(&bad).is_err());
        // Version 2 rejected.
        let bad2 = seq(&[
            int(2),
            oid(&[1, 2, 3]),
            seq(&[alg_id(OID_SHA512, false), octet(&[0u8; 64])]),
            int(1),
            tlv(0x18, b"20261230010742Z"),
        ]);
        assert!(parse_tst_info(&bad2).is_err());
    }
}
