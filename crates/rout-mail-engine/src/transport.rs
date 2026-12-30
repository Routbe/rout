//! Transport security policy: DANE TLSA (RFC 7672 / RFC 6698) and
//! MTA-STS (RFC 8461), Sans-IO (ROUT / Delplanche).
//!
//! DANE: ROUT accepts only usage 3 (DANE-EE) and usage 2
//! (DANE-TA) with selector 1 (SPKI) and matching type 1
//! (SHA-256) — "3 1 1" and "2 1 1". Full-certificate matching
//! (selector 0), SHA-512 (type 2), PKIX usages (0/1) and exact
//! match (type 0) are rejected as policy, not parsed-and-ignored:
//! a TLSA set containing only unacceptable records must fail
//! closed, and a mixed set is evaluated on its acceptable subset
//! with the rejected count reported.
//!
//! MTA-STS: strict policy-file parser (version first, mode,
//! max_age bounds, mx patterns with leftmost-label wildcard only)
//! plus the `_mta-sts` TXT record parser and MX evaluation.
//! Fetching the policy over HTTPS and caching by id= are caller
//! duties; the decision here is pure.

use crate::util::{ct_eq, sha256, valid_domain};

// ------------------------------------------------------------------
// DANE TLSA
// ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaRecord {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    pub cert_data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsaError {
    Malformed,
    UnacceptableParameters,
}

/// The ROUT-acceptable TLSA parameter triples. Alloc-free core,
/// Kani-proven: exactly (3,1,1) and (2,1,1) are acceptable.
#[must_use]
pub fn tlsa_acceptable(usage: u8, selector: u8, matching_type: u8) -> bool {
    (usage == 3 || usage == 2) && selector == 1 && matching_type == 1
}

/// Owner name for SMTP DANE: `_25._tcp.<mx-host>` (RFC 7672 §3).
pub fn tlsa_owner_name(port: u16, mx_host: &str) -> Option<String> {
    let host = mx_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !valid_domain(&host) {
        return None;
    }
    Some(format!("_{port}._tcp.{host}"))
}

/// Parse TLSA RDATA in presentation format:
/// `<usage> <selector> <matching-type> <hex cert data>`.
pub fn parse_tlsa(presentation: &str) -> Result<TlsaRecord, TlsaError> {
    let mut parts = presentation.split_ascii_whitespace();
    let usage: u8 = parts
        .next()
        .ok_or(TlsaError::Malformed)?
        .parse()
        .map_err(|_| TlsaError::Malformed)?;
    let selector: u8 = parts
        .next()
        .ok_or(TlsaError::Malformed)?
        .parse()
        .map_err(|_| TlsaError::Malformed)?;
    let matching_type: u8 = parts
        .next()
        .ok_or(TlsaError::Malformed)?
        .parse()
        .map_err(|_| TlsaError::Malformed)?;
    let hex: String = parts.collect::<Vec<_>>().join("");
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err(TlsaError::Malformed);
    }
    let mut cert_data = Vec::with_capacity(hex.len() / 2);
    let hb = hex.as_bytes();
    for pair in hb.chunks(2) {
        let hi = char::from(pair[0])
            .to_digit(16)
            .ok_or(TlsaError::Malformed)?;
        let lo = char::from(pair[1])
            .to_digit(16)
            .ok_or(TlsaError::Malformed)?;
        cert_data.push(((hi << 4) | lo) as u8);
    }
    if !tlsa_acceptable(usage, selector, matching_type) {
        return Err(TlsaError::UnacceptableParameters);
    }
    if cert_data.len() != 32 {
        // Matching type 1 is SHA-256: anything else is malformed.
        return Err(TlsaError::Malformed);
    }
    Ok(TlsaRecord {
        usage,
        selector,
        matching_type,
        cert_data,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaneDecision {
    pub matched: bool,
    pub acceptable_records: usize,
    pub rejected_records: usize,
}

/// Evaluate a TLSA set against the presented SPKI (DER). For
/// usage 3 the SPKI is the end-entity's; for usage 2 the caller
/// passes the trust-anchor SPKI from the validated chain — chain
/// building is the TLS stack's job, the pin comparison is ours.
/// An empty acceptable set never matches (fail closed).
pub fn evaluate_dane(records: &[&str], spki_der: &[u8]) -> DaneDecision {
    let digest = sha256(spki_der);
    let mut acceptable = 0;
    let mut rejected = 0;
    let mut matched = false;
    for r in records {
        match parse_tlsa(r) {
            Ok(rec) => {
                acceptable += 1;
                if ct_eq(&rec.cert_data, &digest) {
                    matched = true;
                }
            }
            Err(_) => rejected += 1,
        }
    }
    DaneDecision {
        matched: matched && acceptable > 0,
        acceptable_records: acceptable,
        rejected_records: rejected,
    }
}

// ------------------------------------------------------------------
// MTA-STS (RFC 8461)
// ------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StsMode {
    Enforce,
    Testing,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsPolicy {
    pub mode: StsMode,
    pub mx_patterns: Vec<String>,
    pub max_age: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StsError {
    MalformedPolicy,
    MalformedTxt,
}

pub const MAX_STS_MAX_AGE: u64 = 31_557_600; // RFC 8461 §3.2

/// Parse an MTA-STS policy file body. `version: STSv1` must be
/// the first field; singleton fields may not repeat; unknown
/// fields are ignored (RFC 8461 §3.2); `mx` may repeat and is
/// required unless mode is none.
pub fn parse_mta_sts_policy(body: &str) -> Result<MtaStsPolicy, StsError> {
    let mut mode: Option<StsMode> = None;
    let mut max_age: Option<u64> = None;
    let mut mx_patterns: Vec<String> = Vec::new();
    let mut seen_version = false;
    let mut first = true;
    for line in body.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or(StsError::MalformedPolicy)?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if first && k != "version" {
            return Err(StsError::MalformedPolicy);
        }
        first = false;
        match k.as_str() {
            "version" => {
                if seen_version || v != "STSv1" {
                    return Err(StsError::MalformedPolicy);
                }
                seen_version = true;
            }
            "mode" => {
                if mode.is_some() {
                    return Err(StsError::MalformedPolicy);
                }
                mode = Some(match v.to_ascii_lowercase().as_str() {
                    "enforce" => StsMode::Enforce,
                    "testing" => StsMode::Testing,
                    "none" => StsMode::None,
                    _ => return Err(StsError::MalformedPolicy),
                });
            }
            "max_age" => {
                if max_age.is_some() {
                    return Err(StsError::MalformedPolicy);
                }
                let n: u64 = v.parse().map_err(|_| StsError::MalformedPolicy)?;
                if n > MAX_STS_MAX_AGE {
                    return Err(StsError::MalformedPolicy);
                }
                max_age = Some(n);
            }
            "mx" => {
                let pattern = v.to_ascii_lowercase();
                if !valid_mx_pattern(&pattern) {
                    return Err(StsError::MalformedPolicy);
                }
                mx_patterns.push(pattern);
            }
            _ => {}
        }
    }
    if !seen_version {
        return Err(StsError::MalformedPolicy);
    }
    let mode = mode.ok_or(StsError::MalformedPolicy)?;
    let max_age = max_age.ok_or(StsError::MalformedPolicy)?;
    if mode != StsMode::None && mx_patterns.is_empty() {
        return Err(StsError::MalformedPolicy);
    }
    Ok(MtaStsPolicy {
        mode,
        mx_patterns,
        max_age,
    })
}

fn valid_mx_pattern(p: &str) -> bool {
    if let Some(rest) = p.strip_prefix("*.") {
        // Wildcard only as the complete leftmost label, and the
        // remainder must still be a domain (RFC 8461 §3.2).
        valid_domain(rest) && !rest.contains('*')
    } else {
        valid_domain(p) && !p.contains('*')
    }
}

/// MX host vs pattern, alloc-free byte core (Kani-bounded).
/// `*.example` matches exactly one leftmost label:
/// `mail.example` yes, `a.b.example` no, `example` no.
#[must_use]
pub fn mx_matches(pattern: &[u8], host: &[u8]) -> bool {
    if pattern.len() >= 2 && &pattern[..2] == b"*." {
        let suffix = &pattern[1..]; // ".example"
        if host.len() <= suffix.len() {
            return false;
        }
        let (label, rest) = host.split_at(host.len() - suffix.len());
        !label.is_empty() && !label.contains(&b'.') && rest.eq_ignore_ascii_case(suffix)
    } else {
        pattern.eq_ignore_ascii_case(host)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StsDecision {
    /// MX matches and mode=enforce: TLS with valid cert required.
    EnforceTls,
    /// MX matches, mode=testing: report failures, delivery may proceed.
    TestingTls,
    /// No policy effect (mode=none).
    NoPolicy,
    /// MX does not match any pattern: in enforce mode delivery
    /// must not proceed to this MX (RFC 8461 §5).
    MxNotAuthorised,
}

pub fn evaluate_mta_sts(policy: &MtaStsPolicy, mx_host: &str) -> StsDecision {
    if policy.mode == StsMode::None {
        return StsDecision::NoPolicy;
    }
    let host = mx_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let matched = policy
        .mx_patterns
        .iter()
        .any(|p| mx_matches(p.as_bytes(), host.as_bytes()));
    if !matched {
        return StsDecision::MxNotAuthorised;
    }
    match policy.mode {
        StsMode::Enforce => StsDecision::EnforceTls,
        StsMode::Testing => StsDecision::TestingTls,
        StsMode::None => StsDecision::NoPolicy,
    }
}

/// Parse `_mta-sts.<domain>` TXT: `v=STSv1; id=<id>`.
/// Returns the policy id used for cache invalidation.
pub fn parse_mta_sts_txt(txt: &str) -> Result<String, StsError> {
    let mut id: Option<String> = None;
    let mut seen_version = false;
    let mut first = true;
    for part in txt.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').ok_or(StsError::MalformedTxt)?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if first && (k != "v" || v != "STSv1") {
            return Err(StsError::MalformedTxt);
        }
        first = false;
        match k.as_str() {
            "v" => {
                if seen_version {
                    return Err(StsError::MalformedTxt);
                }
                seen_version = true;
            }
            "id" => {
                if id.is_some()
                    || v.is_empty()
                    || v.len() > 32
                    || !v.bytes().all(|c| c.is_ascii_alphanumeric())
                {
                    return Err(StsError::MalformedTxt);
                }
                id = Some(v.to_string());
            }
            _ => {}
        }
    }
    if !seen_version {
        return Err(StsError::MalformedTxt);
    }
    id.ok_or(StsError::MalformedTxt)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::util::hex;

    #[test]
    fn dane_311_211_only() {
        let spki = b"fake-spki-der-for-test";
        let digest = hex(&sha256(spki));
        assert!(tlsa_acceptable(3, 1, 1));
        assert!(tlsa_acceptable(2, 1, 1));
        assert!(!tlsa_acceptable(3, 0, 1));
        assert!(!tlsa_acceptable(3, 1, 2));
        assert!(!tlsa_acceptable(1, 1, 1));
        assert!(!tlsa_acceptable(0, 1, 1));
        let good = format!("3 1 1 {digest}");
        let d = evaluate_dane(&[&good], spki);
        assert!(d.matched && d.acceptable_records == 1);
        // Wrong digest does not match.
        let bad = format!("3 1 1 {}", "00".repeat(32));
        assert!(!evaluate_dane(&[&bad], spki).matched);
        // Only unacceptable records: fail closed, counted.
        let pkix = format!("1 1 1 {digest}");
        let d = evaluate_dane(&[&pkix], spki);
        assert!(!d.matched && d.acceptable_records == 0 && d.rejected_records == 1);
        // Mixed set: acceptable subset decides.
        let d = evaluate_dane(&[&pkix, &good], spki);
        assert!(d.matched && d.rejected_records == 1);
        assert_eq!(
            tlsa_owner_name(25, "Mail.Routmail.EU.").as_deref(),
            Some("_25._tcp.mail.routmail.eu")
        );
        assert_eq!(tlsa_owner_name(25, "not a host"), None);
        assert!(parse_tlsa("3 1 1 zz").is_err());
        assert!(parse_tlsa(&format!("3 1 1 {}", "ab".repeat(16))).is_err());
    }

    #[test]
    fn mta_sts_policy_and_evaluation() {
        let policy = parse_mta_sts_policy(
            "version: STSv1\r\nmode: enforce\r\nmx: mail.routmail.eu\r\nmx: *.routmail.eu\r\nmax_age: 604800\r\n",
        )
        .unwrap();
        assert_eq!(policy.mode, StsMode::Enforce);
        assert_eq!(
            evaluate_mta_sts(&policy, "mail.routmail.eu"),
            StsDecision::EnforceTls
        );
        assert_eq!(
            evaluate_mta_sts(&policy, "mx2.routmail.eu"),
            StsDecision::EnforceTls
        );
        assert_eq!(
            evaluate_mta_sts(&policy, "a.b.routmail.eu"),
            StsDecision::MxNotAuthorised
        );
        assert_eq!(
            evaluate_mta_sts(&policy, "routmail.eu"),
            StsDecision::MxNotAuthorised
        );
        assert_eq!(
            evaluate_mta_sts(&policy, "mail.evil.example"),
            StsDecision::MxNotAuthorised
        );
        assert!(mx_matches(b"*.routmail.eu", b"mail.routmail.eu"));
        assert!(!mx_matches(b"*.routmail.eu", b"a.b.routmail.eu"));
        assert!(!mx_matches(b"*.routmail.eu", b"routmail.eu"));
        // Malformed policies.
        assert!(parse_mta_sts_policy(
            "mode: enforce\nversion: STSv1\nmax_age: 1\nmx: mail.routmail.eu"
        )
        .is_err());
        assert!(parse_mta_sts_policy(
            "version: STSv1\nmode: enforce\nmode: none\nmax_age: 1\nmx: mail.routmail.eu"
        )
        .is_err());
        assert!(parse_mta_sts_policy(
            "version: STSv1\nmode: enforce\nmax_age: 99999999\nmx: mail.routmail.eu"
        )
        .is_err());
        assert!(parse_mta_sts_policy("version: STSv1\nmode: enforce\nmax_age: 1").is_err());
        assert!(
            parse_mta_sts_policy("version: STSv1\nmode: enforce\nmax_age: 1\nmx: mail.*.eu")
                .is_err()
        );
        // TXT record.
        assert_eq!(
            parse_mta_sts_txt("v=STSv1; id=20261230a").unwrap(),
            "20261230a"
        );
        assert!(parse_mta_sts_txt("v=STSv1").is_err());
        assert!(parse_mta_sts_txt("id=abc; v=STSv1").is_err());
    }
}
