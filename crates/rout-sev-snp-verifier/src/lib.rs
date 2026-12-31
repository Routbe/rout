//! AMD SEV-SNP attestation verifier — ROUT / Delplanche.
//!
//! Verifies, fail-closed and offline:
//!   pinned ARK (self-signed) -> ASK -> VCEK -> attestation report
//! plus report policy (debug/SMT/VMPL), TCB floors (reported, committed
//! and launch TCB), VCEK TCB-extension equality with the reported TCB,
//! launch measurement, chip id, and a dm-verity binding in `report_data`:
//!
//!   report_data == SHA-512("ROUT-SEV-SNP-DMVERITY-v1\0"
//!                          || dm_verity_root_hash[32] || nonce[32])
//!
//! Trust model: the ARK is *pinned* by SHA-256 of its SubjectPublicKeyInfo.
//! A self-signed certificate that merely calls itself "ARK" proves nothing
//! and is rejected. Revocation (AMD KDS CRL), certificate fetching and any
//! hardware interaction are out of scope: the caller supplies DER bytes and
//! must check revocation/freshness of the chain out of band. This crate
//! makes no claim that any real SEV-SNP hardware produced a report; the
//! test fixtures are synthetic (see docs/track-d-sev-snp/README.md).
//!
//! Report layout follows the AMD SEV-SNP ABI specification attestation
//! report (1184 bytes, signature over the first 672 bytes, ECDSA P-384
//! with SHA-384, `signature_algo == 1`, r/s little-endian in 72-byte
//! fields). Certificate signature algorithm must be ecdsa-with-SHA384.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

/// Total attestation report size in bytes.
pub const REPORT_LEN: usize = 1184;
/// Bytes covered by the report signature (everything before the signature).
pub const REPORT_SIGNED_LEN: usize = 672;
/// Domain separator for the dm-verity `report_data` binding.
pub const DMVERITY_DOMAIN: &[u8] = b"ROUT-SEV-SNP-DMVERITY-v1\0";

const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// AMD VCEK TCB extension prefix 1.3.6.1.4.1.3704.1.3.<n>:
/// 1 = boot loader, 2 = TEE, 3 = SNP, 4 = microcode, 5 = FMC (Turin).
const OID_AMD_TCB_PREFIX: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xa2, 0x7c, 0x01, 0x03];

/// TCB version components (one byte each in the report's u64 fields).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tcb {
    /// Boot loader SVN.
    pub boot_loader: u8,
    /// TEE (PSP OS) SVN.
    pub tee: u8,
    /// FMC SVN (Turin; zero on Milan/Genoa).
    pub fmc: u8,
    /// SNP firmware SVN.
    pub snp: u8,
    /// Microcode SVN.
    pub microcode: u8,
}

impl Tcb {
    fn from_u64(v: u64) -> Self {
        let b = v.to_le_bytes();
        Tcb {
            boot_loader: b[0],
            tee: b[1],
            fmc: b[2],
            snp: b[6],
            microcode: b[7],
        }
    }
    fn at_least(&self, floor: &Tcb) -> bool {
        self.boot_loader >= floor.boot_loader
            && self.tee >= floor.tee
            && self.fmc >= floor.fmc
            && self.snp >= floor.snp
            && self.microcode >= floor.microcode
    }
}

/// Caller policy. Every field is mandatory: there is no "skip check" mode.
#[derive(Clone, Debug)]
pub struct Policy {
    /// SHA-256 of the pinned ARK SubjectPublicKeyInfo (DER).
    pub ark_spki_sha256: [u8; 32],
    /// Minimum TCB, applied component-wise to reported, committed and
    /// launch TCB.
    pub min_tcb: Tcb,
    /// Expected launch measurement (48 bytes).
    pub expected_measurement: [u8; 48],
    /// Expected dm-verity root hash bound into `report_data`.
    pub dm_verity_root_hash: [u8; 32],
    /// Caller nonce/context bound into `report_data` (freshness is the
    /// caller's responsibility: use an unpredictable per-request nonce).
    pub binding_nonce: [u8; 32],
    /// Expected chip id, if the deployment pins a physical CPU.
    pub expected_chip_id: Option<[u8; 64]>,
    /// Current time, Unix seconds. Supplied by the caller; the core reads
    /// no clock.
    pub now_unix: i64,
    /// Highest acceptable VMPL (0 is most privileged).
    pub max_vmpl: u32,
    /// Allow SMT in the guest policy. Default deployments should refuse.
    pub allow_smt: bool,
}

/// Fields of a report that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// Report version.
    pub version: u32,
    /// Guest SVN.
    pub guest_svn: u32,
    /// Raw guest policy bits.
    pub guest_policy: u64,
    /// VMPL the report was requested from.
    pub vmpl: u32,
    /// Reported TCB (matches the VCEK extensions).
    pub reported_tcb: Tcb,
    /// Committed TCB.
    pub committed_tcb: Tcb,
    /// Launch TCB.
    pub launch_tcb: Tcb,
    /// Launch measurement.
    pub measurement: [u8; 48],
    /// Chip id (64 bytes; may be masked by firmware policy).
    pub chip_id: [u8; 64],
    /// Host data (32 bytes, hypervisor-supplied; informational only).
    pub host_data: [u8; 32],
}

/// Every rejection is a distinct variant so a tamper test can assert the
/// exact gate that fired instead of a generic failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed DER / certificate structure.
    Der,
    /// Unsupported algorithm OID (not ECDSA P-384 / SHA-384).
    Algorithm,
    /// Certificate validity window does not contain `now_unix`, or the
    /// time encoding is not the strict `...Z` form.
    Validity,
    /// Issuer/subject chaining mismatch.
    ChainName,
    /// Certificate signature does not verify.
    ChainSignature,
    /// ARK does not match the pinned SPKI hash, or is not self-signed.
    ArkPin,
    /// BasicConstraints / KeyUsage does not permit the chain role.
    CaRole,
    /// Two chain certificates share a key, or a serial is negative.
    Degenerate,
    /// VCEK TCB extensions missing, duplicated or unequal to reported TCB.
    VcekTcb,
    /// Report is not exactly 1184 bytes.
    ReportLen,
    /// Report version or signature algorithm unsupported.
    ReportVersion,
    /// Guest policy allows debug, or SMT while policy forbids it.
    GuestPolicy,
    /// VMPL above the policy maximum.
    Vmpl,
    /// A TCB field is below the policy floor.
    TcbFloor,
    /// Measurement differs from policy.
    Measurement,
    /// `report_data` is not the dm-verity binding for policy root+nonce.
    DmVerityBinding,
    /// Chip id zero or differs from the pinned chip id.
    ChipId,
    /// Reserved report/signature bytes are non-zero.
    Reserved,
    /// Report signature malformed or does not verify under the VCEK.
    ReportSignature,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for i in 0..a.len() {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

/// The `report_data` value a guest must request for this dm-verity root
/// hash and caller nonce.
pub fn report_data_binding(dm_verity_root_hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DMVERITY_DOMAIN);
    h.update(dm_verity_root_hash);
    h.update(nonce);
    h.finalize().into()
}

// ---------------------------------------------------------------- DER ----

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
}

/// Parse one DER TLV at the start of `buf`. Rejects multi-byte tags,
/// indefinite lengths and non-minimal length encodings.
fn parse_tlv(buf: &[u8]) -> Result<(Tlv<'_>, usize), Error> {
    if buf.len() < 2 {
        return Err(Error::Der);
    }
    let tag = buf[0];
    if tag & 0x1f == 0x1f {
        return Err(Error::Der);
    }
    let first = buf[1];
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 2 || buf.len() < 2 + n {
            return Err(Error::Der);
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | buf[2 + i] as usize;
        }
        // Minimal encoding: long form only for >= 128, no leading zero.
        if v < 128 || buf[2] == 0 {
            return Err(Error::Der);
        }
        (v, 2 + n)
    };
    if buf.len() < hdr + len {
        return Err(Error::Der);
    }
    Ok((
        Tlv {
            tag,
            content: &buf[hdr..hdr + len],
            full: &buf[..hdr + len],
        },
        hdr + len,
    ))
}

/// Split a constructed content into child TLVs (bounded count).
fn children<'a>(content: &'a [u8], max: usize) -> Result<Vec<Tlv<'a>>, Error> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        if out.len() >= max {
            return Err(Error::Der);
        }
        let (tlv, used) = parse_tlv(rest)?;
        out.push(tlv);
        rest = &rest[used..];
    }
    Ok(out)
}

fn expect(tlv: &Tlv, tag: u8) -> Result<(), Error> {
    if tlv.tag == tag {
        Ok(())
    } else {
        Err(Error::Der)
    }
}

fn oid_content<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8], Error> {
    expect(tlv, 0x06)?;
    if tlv.content.is_empty() || tlv.content[tlv.content.len() - 1] & 0x80 != 0 {
        return Err(Error::Der);
    }
    Ok(tlv.content)
}

/// Check an AlgorithmIdentifier is exactly `oid` with absent or NULL params.
fn check_alg(tlv: &Tlv, oid: &[u8]) -> Result<(), Error> {
    expect(tlv, 0x30)?;
    let parts = children(tlv.content, 2)?;
    if parts.is_empty() || oid_content(&parts[0])? != oid {
        return Err(Error::Algorithm);
    }
    if parts.len() == 2 && !(parts[1].tag == 0x05 && parts[1].content.is_empty()) {
        return Err(Error::Algorithm);
    }
    Ok(())
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_time(tlv: &Tlv) -> Result<i64, Error> {
    let s = tlv.content;
    let digits = |b: &[u8]| -> Result<i64, Error> {
        let mut v: i64 = 0;
        for &c in b {
            if !c.is_ascii_digit() {
                return Err(Error::Validity);
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Ok(v)
    };
    let (year, rest) = match tlv.tag {
        0x17 => {
            // UTCTime YYMMDDHHMMSSZ
            if s.len() != 13 || s[12] != b'Z' {
                return Err(Error::Validity);
            }
            let yy = digits(&s[0..2])?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..12])
        }
        0x18 => {
            // GeneralizedTime YYYYMMDDHHMMSSZ
            if s.len() != 15 || s[14] != b'Z' {
                return Err(Error::Validity);
            }
            (digits(&s[0..4])?, &s[4..14])
        }
        _ => return Err(Error::Validity),
    };
    let (mo, d, hh, mi, ss) = (
        digits(&rest[0..2])?,
        digits(&rest[2..4])?,
        digits(&rest[4..6])?,
        digits(&rest[6..8])?,
        digits(&rest[8..10])?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || hh > 23 || mi > 59 || ss > 60 {
        return Err(Error::Validity);
    }
    Ok(days_from_civil(year, mo, d) * 86400 + hh * 3600 + mi * 60 + ss)
}

// --------------------------------------------------------- certificate ----

struct Cert<'a> {
    tbs: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    spki_der: &'a [u8],
    key: VerifyingKey,
    not_before: i64,
    not_after: i64,
    signature_der: &'a [u8],
    ca: Option<bool>,
    key_usage: Option<u8>,
    amd_tcb: [Option<u8>; 5],
}

fn parse_cert(der: &[u8]) -> Result<Cert<'_>, Error> {
    if der.len() > 16_384 {
        return Err(Error::Der);
    }
    let (outer, used) = parse_tlv(der)?;
    expect(&outer, 0x30)?;
    if used != der.len() {
        return Err(Error::Der); // trailing bytes
    }
    let parts = children(outer.content, 3)?;
    if parts.len() != 3 {
        return Err(Error::Der);
    }
    let (tbs_tlv, alg_tlv, sig_tlv) = (parts[0], parts[1], parts[2]);
    expect(&tbs_tlv, 0x30)?;
    check_alg(&alg_tlv, OID_ECDSA_SHA384)?;
    expect(&sig_tlv, 0x03)?;
    if sig_tlv.content.first() != Some(&0) {
        return Err(Error::Der); // BIT STRING unused-bits must be 0
    }

    let f = children(tbs_tlv.content, 12)?;
    let mut i = 0;
    if f.first().map(|t| t.tag) == Some(0xa0) {
        let v = children(f[0].content, 1)?;
        if v.len() != 1 || v[0].tag != 0x02 || v[0].content != [2] {
            return Err(Error::Der); // only X.509 v3
        }
        i = 1;
    }
    // serial, signature, issuer, validity, subject, spki = 6 mandatory
    if f.len() < i + 6 {
        return Err(Error::Der);
    }
    let serial = f[i];
    expect(&serial, 0x02)?;
    if serial.content.is_empty() || serial.content[0] & 0x80 != 0 {
        return Err(Error::Degenerate); // negative serial
    }
    check_alg(&f[i + 1], OID_ECDSA_SHA384)?;
    if f[i + 1].full != alg_tlv.full {
        return Err(Error::Algorithm); // inner/outer alg must match byte-wise
    }
    let issuer = f[i + 2];
    expect(&issuer, 0x30)?;
    let validity = children(f[i + 3].content, 2)?;
    expect(&f[i + 3], 0x30)?;
    if validity.len() != 2 {
        return Err(Error::Der);
    }
    let not_before = parse_time(&validity[0])?;
    let not_after = parse_time(&validity[1])?;
    if not_after < not_before {
        return Err(Error::Validity);
    }
    let subject = f[i + 4];
    expect(&subject, 0x30)?;
    let spki = f[i + 5];
    expect(&spki, 0x30)?;
    let spki_parts = children(spki.content, 2)?;
    if spki_parts.len() != 2 {
        return Err(Error::Der);
    }
    // SPKI algorithm: ecPublicKey + secp384r1 curve OID as parameter.
    expect(&spki_parts[0], 0x30)?;
    let alg_parts = children(spki_parts[0].content, 2)?;
    if alg_parts.len() != 2
        || oid_content(&alg_parts[0])? != OID_EC_PUBLIC_KEY
        || oid_content(&alg_parts[1])? != OID_SECP384R1
    {
        return Err(Error::Algorithm);
    }
    expect(&spki_parts[1], 0x03)?;
    let point = spki_parts[1].content;
    if point.len() != 98 || point[0] != 0 || point[1] != 0x04 {
        return Err(Error::Algorithm); // uncompressed P-384 point only
    }
    let key = VerifyingKey::from_sec1_bytes(&point[1..]).map_err(|_| Error::Algorithm)?;

    // Optional [1]/[2] unique ids, then [3] extensions.
    let mut ca = None;
    let mut key_usage = None;
    let mut amd_tcb: [Option<u8>; 5] = [None; 5];
    let mut seen_oids: Vec<&[u8]> = Vec::new();
    for extra in &f[i + 6..] {
        match extra.tag {
            0x81 | 0x82 => {}
            0xa3 => {
                let seq = children(extra.content, 1)?;
                if seq.len() != 1 {
                    return Err(Error::Der);
                }
                expect(&seq[0], 0x30)?;
                for ext in children(seq[0].content, 32)? {
                    expect(&ext, 0x30)?;
                    let e = children(ext.content, 3)?;
                    if e.len() < 2 || e.len() > 3 {
                        return Err(Error::Der);
                    }
                    let oid = oid_content(&e[0])?;
                    if seen_oids.contains(&oid) {
                        return Err(Error::Der); // duplicate extension
                    }
                    seen_oids.push(oid);
                    let value = e[e.len() - 1];
                    expect(&value, 0x04)?;
                    if oid == OID_BASIC_CONSTRAINTS {
                        let bc = children(value.content, 1)?;
                        if bc.len() != 1 {
                            return Err(Error::Der);
                        }
                        expect(&bc[0], 0x30)?;
                        let inner = children(bc[0].content, 2)?;
                        ca = Some(
                            inner
                                .first()
                                .map(|t| t.tag == 0x01 && t.content.iter().any(|&b| b != 0))
                                .unwrap_or(false),
                        );
                    } else if oid == OID_KEY_USAGE {
                        let (bs, used) = parse_tlv(value.content)?;
                        expect(&bs, 0x03)?;
                        if used != value.content.len() || bs.content.len() < 2 {
                            return Err(Error::Der);
                        }
                        key_usage = Some(bs.content[1]);
                    } else if oid.len() == OID_AMD_TCB_PREFIX.len() + 1
                        && &oid[..OID_AMD_TCB_PREFIX.len()] == OID_AMD_TCB_PREFIX
                    {
                        let n = oid[OID_AMD_TCB_PREFIX.len()];
                        if !(1..=5).contains(&n) {
                            continue;
                        }
                        // AMD encodes the SVN as a DER INTEGER inside the
                        // OCTET STRING; accept that or one raw byte.
                        // UNVERIFIED against a real VCEK sample (BLOCKED:
                        // no SEV-SNP hardware / sample in this deployment).
                        let v = value.content;
                        let svn = if v.len() == 1 {
                            v[0]
                        } else {
                            let (int, used) = parse_tlv(v)?;
                            expect(&int, 0x02)?;
                            if used != v.len() || int.content.len() != 1 {
                                return Err(Error::VcekTcb);
                            }
                            int.content[0]
                        };
                        amd_tcb[(n - 1) as usize] = Some(svn);
                    }
                }
            }
            _ => return Err(Error::Der),
        }
    }

    Ok(Cert {
        tbs: tbs_tlv.full,
        issuer: issuer.full,
        subject: subject.full,
        spki_der: spki.full,
        key,
        not_before,
        not_after,
        signature_der: &sig_tlv.content[1..],
        ca,
        key_usage,
        amd_tcb,
    })
}

fn verify_cert_sig(child: &Cert, issuer_key: &VerifyingKey) -> Result<(), Error> {
    let sig = Signature::from_der(child.signature_der).map_err(|_| Error::ChainSignature)?;
    issuer_key
        .verify(child.tbs, &sig)
        .map_err(|_| Error::ChainSignature)
}

fn check_validity(c: &Cert, now: i64) -> Result<(), Error> {
    if now < c.not_before || now > c.not_after {
        Err(Error::Validity)
    } else {
        Ok(())
    }
}

// -------------------------------------------------------------- report ----

fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn u64le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Verify a full chain + report against `policy`. Fail-closed: any
/// structural, cryptographic or policy deviation is an `Err`.
pub fn verify(
    ark_der: &[u8],
    ask_der: &[u8],
    vcek_der: &[u8],
    report: &[u8],
    policy: &Policy,
) -> Result<Verified, Error> {
    let ark = parse_cert(ark_der)?;
    let ask = parse_cert(ask_der)?;
    let vcek = parse_cert(vcek_der)?;

    // ARK: pinned, self-signed, CA.
    let pin: [u8; 32] = Sha256::digest(ark.spki_der).into();
    if !ct_eq(&pin, &policy.ark_spki_sha256) {
        return Err(Error::ArkPin);
    }
    if ark.issuer != ark.subject {
        return Err(Error::ArkPin);
    }
    verify_cert_sig(&ark, &ark.key)?;
    if ark.ca != Some(true) {
        return Err(Error::CaRole);
    }
    // ASK: issued by ARK, CA. VCEK: issued by ASK, not a CA.
    if ask.issuer != ark.subject || vcek.issuer != ask.subject {
        return Err(Error::ChainName);
    }
    verify_cert_sig(&ask, &ark.key)?;
    verify_cert_sig(&vcek, &ask.key)?;
    if ask.ca != Some(true) || vcek.ca == Some(true) {
        return Err(Error::CaRole);
    }
    // KeyUsage, when present: ARK/ASK keyCertSign (0x04), VCEK
    // digitalSignature (0x80).
    for (c, bit) in [(&ark, 0x04u8), (&ask, 0x04), (&vcek, 0x80)] {
        if let Some(ku) = c.key_usage {
            if ku & bit == 0 {
                return Err(Error::CaRole);
            }
        }
    }
    if ark.spki_der == ask.spki_der
        || ask.spki_der == vcek.spki_der
        || ark.spki_der == vcek.spki_der
    {
        return Err(Error::Degenerate);
    }
    for c in [&ark, &ask, &vcek] {
        check_validity(c, policy.now_unix)?;
    }

    // Report structure and policy fields (offsets: AMD SNP ABI spec).
    if report.len() != REPORT_LEN {
        return Err(Error::ReportLen);
    }
    let version = u32le(report, 0x00);
    if !(2..=3).contains(&version) || u32le(report, 0x34) != 1 {
        return Err(Error::ReportVersion); // sig_algo 1 = ECDSA P-384/SHA-384
    }
    let guest_policy = u64le(report, 0x08);
    if guest_policy & (1 << 19) != 0 {
        return Err(Error::GuestPolicy); // debug allowed
    }
    if !policy.allow_smt && guest_policy & (1 << 16) != 0 {
        return Err(Error::GuestPolicy); // SMT allowed
    }
    let vmpl = u32le(report, 0x30);
    if vmpl > policy.max_vmpl {
        return Err(Error::Vmpl);
    }
    // Reserved areas must be zero at these report versions.
    if report[0x188..0x1a0].iter().any(|&b| b != 0)
        || report[0x1f8..REPORT_SIGNED_LEN].iter().any(|&b| b != 0)
    {
        return Err(Error::Reserved);
    }

    let reported_tcb = Tcb::from_u64(u64le(report, 0x180));
    let committed_tcb = Tcb::from_u64(u64le(report, 0x1e0));
    let launch_tcb = Tcb::from_u64(u64le(report, 0x1f0));
    for tcb in [reported_tcb, committed_tcb, launch_tcb] {
        if !tcb.at_least(&policy.min_tcb) {
            return Err(Error::TcbFloor);
        }
    }
    // VCEK was issued for exactly the reported TCB.
    let ext = vcek.amd_tcb;
    if ext[0] != Some(reported_tcb.boot_loader)
        || ext[1] != Some(reported_tcb.tee)
        || ext[2] != Some(reported_tcb.snp)
        || ext[3] != Some(reported_tcb.microcode)
        || (ext[4].is_some() && ext[4] != Some(reported_tcb.fmc))
    {
        return Err(Error::VcekTcb);
    }

    let measurement: [u8; 48] = report[0x90..0xc0].try_into().unwrap();
    if !ct_eq(&measurement, &policy.expected_measurement) {
        return Err(Error::Measurement);
    }
    let expected_rd = report_data_binding(&policy.dm_verity_root_hash, &policy.binding_nonce);
    if !ct_eq(&report[0x50..0x90], &expected_rd) {
        return Err(Error::DmVerityBinding);
    }
    let chip_id: [u8; 64] = report[0x1a0..0x1e0].try_into().unwrap();
    if chip_id.iter().all(|&b| b == 0) {
        return Err(Error::ChipId);
    }
    if let Some(expected) = &policy.expected_chip_id {
        if !ct_eq(&chip_id, expected) {
            return Err(Error::ChipId);
        }
    }

    // Report signature: r, s little-endian in 72-byte fields, tail zero.
    let sig_bytes = &report[REPORT_SIGNED_LEN..];
    if sig_bytes[48..72].iter().any(|&b| b != 0)
        || sig_bytes[72 + 48..144].iter().any(|&b| b != 0)
        || sig_bytes[144..].iter().any(|&b| b != 0)
    {
        return Err(Error::Reserved);
    }
    let mut r = [0u8; 48];
    let mut s = [0u8; 48];
    for i in 0..48 {
        r[i] = sig_bytes[47 - i];
        s[i] = sig_bytes[72 + 47 - i];
    }
    let sig = Signature::from_scalars(r, s).map_err(|_| Error::ReportSignature)?;
    vcek.key
        .verify(&report[..REPORT_SIGNED_LEN], &sig)
        .map_err(|_| Error::ReportSignature)?;

    Ok(Verified {
        version,
        guest_svn: u32le(report, 0x04),
        guest_policy,
        vmpl,
        reported_tcb,
        committed_tcb,
        launch_tcb,
        measurement,
        chip_id,
        host_data: report[0xc0..0xe0].try_into().unwrap(),
    })
}
