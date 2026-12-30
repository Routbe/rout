//! RFC 7489 DMARC: record parsing, organisational-domain
//! alignment, policy application (ROUT / Delplanche).
//!
//! Sans-IO: the caller fetches `_dmarc.<domain>` TXT and supplies
//! the public-suffix set (the PSL is data with its own update
//! cadence; baking a stale copy into the engine would be theatre).
//! [`organisational_domain`] implements the RFC 7489 §3.2
//! algorithm against that set: longest matching public suffix,
//! plus one label; a domain that *is* a public suffix has no
//! organisational domain.
//!
//! ROUT additions, labelled as policy, not RFC:
//! * **Linked pinning** — once a sender domain has passed DMARC
//!   for an alias, the aligned domain (SPF MAIL FROM domain or
//!   DKIM d=) is pinned; a later message aligning through a
//!   *different* domain under the same organisational domain
//!   (subdomain takeover shape) fails the pin even though RFC
//!   relaxed alignment would pass.
//! * **Reverse-alias binding** — when a message arrived via a
//!   reverse alias, the alias domain must be the organisational
//!   domain the pin was created for, so a harvested alias cannot
//!   be replayed under another ROUT domain.

use crate::util::valid_domain;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignmentMode {
    Relaxed,
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcRecord {
    pub policy: DmarcPolicy,
    pub subdomain_policy: Option<DmarcPolicy>,
    pub pct: u8,
    pub adkim: AlignmentMode,
    pub aspf: AlignmentMode,
    pub rua: Vec<String>,
    pub ruf: Vec<String>,
    pub fo: u8,
    pub ri: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcError {
    MalformedRecord,
    MultipleRecords,
    NoRecord,
}

fn parse_policy(v: &str) -> Result<DmarcPolicy, DmarcError> {
    match v.to_ascii_lowercase().as_str() {
        "none" => Ok(DmarcPolicy::None),
        "quarantine" => Ok(DmarcPolicy::Quarantine),
        "reject" => Ok(DmarcPolicy::Reject),
        _ => Err(DmarcError::MalformedRecord),
    }
}

fn parse_alignment(v: &str) -> Result<AlignmentMode, DmarcError> {
    match v.to_ascii_lowercase().as_str() {
        "r" => Ok(AlignmentMode::Relaxed),
        "s" => Ok(AlignmentMode::Strict),
        _ => Err(DmarcError::MalformedRecord),
    }
}

fn parse_report_uris(v: &str) -> Result<Vec<String>, DmarcError> {
    let mut out = Vec::new();
    for uri in v.split(',') {
        let uri = uri.trim();
        // RFC 7489 §6.2: dmarc-uri is a URI, optionally with
        // "!size" suffix; ROUT only accepts mailto: report targets.
        let (addr, _size) = match uri.split_once('!') {
            Some((a, s)) => {
                if s.is_empty()
                    || !s[..s.len() - 1].bytes().all(|c| c.is_ascii_digit())
                    || !matches!(s.as_bytes()[s.len() - 1], b'k' | b'm' | b'g' | b't')
                {
                    return Err(DmarcError::MalformedRecord);
                }
                (a, Some(s))
            }
            None => (uri, None),
        };
        let mailbox = addr
            .strip_prefix("mailto:")
            .ok_or(DmarcError::MalformedRecord)?;
        let (local, domain) = mailbox
            .rsplit_once('@')
            .ok_or(DmarcError::MalformedRecord)?;
        if local.is_empty() || !valid_domain(&domain.to_ascii_lowercase()) {
            return Err(DmarcError::MalformedRecord);
        }
        out.push(uri.to_string());
    }
    if out.is_empty() {
        return Err(DmarcError::MalformedRecord);
    }
    Ok(out)
}

/// Parse one DMARC TXT record. `v=DMARC1` must be first, `p=` is
/// required, duplicate tags are malformed, unknown tags ignored
/// (RFC 7489 §6.3) except that a second `v=` is a duplicate.
pub fn parse_dmarc_record(txt: &str) -> Result<DmarcRecord, DmarcError> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut policy = None;
    let mut subdomain_policy = None;
    let mut pct = 100u8;
    let mut adkim = AlignmentMode::Relaxed;
    let mut aspf = AlignmentMode::Relaxed;
    let mut rua = Vec::new();
    let mut ruf = Vec::new();
    let mut fo = 0u8;
    let mut ri = 86_400u64;
    let mut first = true;
    for part in txt.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').ok_or(DmarcError::MalformedRecord)?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if first && (k != "v" || !v.eq_ignore_ascii_case("DMARC1")) {
            return Err(DmarcError::MalformedRecord);
        }
        first = false;
        if !seen.insert(k.clone()) {
            return Err(DmarcError::MalformedRecord);
        }
        match k.as_str() {
            "v" => {}
            "p" => policy = Some(parse_policy(v)?),
            "sp" => subdomain_policy = Some(parse_policy(v)?),
            "pct" => {
                pct = v.parse().map_err(|_| DmarcError::MalformedRecord)?;
                if pct > 100 {
                    return Err(DmarcError::MalformedRecord);
                }
            }
            "adkim" => adkim = parse_alignment(v)?,
            "aspf" => aspf = parse_alignment(v)?,
            "rua" => rua = parse_report_uris(v)?,
            "ruf" => ruf = parse_report_uris(v)?,
            "fo" => {
                fo = v.parse().map_err(|_| DmarcError::MalformedRecord)?;
                if fo > 1 {
                    // RFC 7489 defines 0/1; d/s are later extensions
                    // we do not silently reinterpret.
                    return Err(DmarcError::MalformedRecord);
                }
            }
            "ri" => ri = v.parse().map_err(|_| DmarcError::MalformedRecord)?,
            "rf" if !v.eq_ignore_ascii_case("afrf") => {
                return Err(DmarcError::MalformedRecord);
            }
            "rf" => {}
            _ => {}
        }
    }
    Ok(DmarcRecord {
        policy: policy.ok_or(DmarcError::MalformedRecord)?,
        subdomain_policy,
        pct,
        adkim,
        aspf,
        rua,
        ruf,
        fo,
        ri,
    })
}

/// Select the DMARC record from TXT strings at `_dmarc.<domain>`.
/// More than one `v=DMARC1` record is an error (RFC 7489 §6.6.3:
/// treat as no policy — we surface it so policy can fail closed).
pub fn select_dmarc_record(txts: &[String]) -> Result<DmarcRecord, DmarcError> {
    let mut found: Option<&String> = None;
    for t in txts {
        let lower = t.trim().to_ascii_lowercase();
        if lower.starts_with("v=dmarc1") {
            if found.is_some() {
                return Err(DmarcError::MultipleRecords);
            }
            found = Some(t);
        }
    }
    match found {
        Some(t) => parse_dmarc_record(t),
        None => Err(DmarcError::NoRecord),
    }
}

fn norm(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Organisational domain per RFC 7489 §3.2 against a caller
/// supplied public-suffix set (lowercase, no leading dot; wildcard
/// and exception PSL rules must be pre-expanded by the caller —
/// documented limit, the set is data).
pub fn organisational_domain(domain: &str, public_suffixes: &HashSet<String>) -> Option<String> {
    let domain = norm(domain);
    if !valid_domain(&domain) && !domain.contains('.') {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    // Longest suffix that is a public suffix.
    let mut suffix_len = 1usize; // default: TLD is the public suffix
    for i in 0..labels.len() {
        let candidate = labels[i..].join(".");
        if public_suffixes.contains(&candidate) {
            suffix_len = labels.len() - i;
            break;
        }
    }
    if labels.len() <= suffix_len {
        return None; // domain is itself a public suffix
    }
    Some(labels[labels.len() - suffix_len - 1..].join("."))
}

/// Alignment check (RFC 7489 §3.1): strict = exact domain match,
/// relaxed = same organisational domain.
pub fn aligned(
    header_from_domain: &str,
    auth_domain: &str,
    mode: AlignmentMode,
    public_suffixes: &HashSet<String>,
) -> bool {
    let from = norm(header_from_domain);
    let auth = norm(auth_domain);
    match mode {
        AlignmentMode::Strict => from == auth,
        AlignmentMode::Relaxed => {
            if from == auth {
                return true;
            }
            match (
                organisational_domain(&from, public_suffixes),
                organisational_domain(&auth, public_suffixes),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    Pass,
    Fail,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcInput {
    pub header_from_domain: String,
    /// Domain the DMARC record was found at (organisational domain
    /// when the From domain itself had no record).
    pub record_domain: String,
    pub spf: AuthOutcome,
    pub spf_domain: Option<String>,
    pub dkim: AuthOutcome,
    pub dkim_domain: Option<String>,
    /// Deterministic 0..100 sampling bucket for pct= (caller hashes
    /// Message-ID or similar; the engine never rolls dice).
    pub pct_bucket: u8,
}

/// ROUT linked pin: created on first DMARC pass for an alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedPin {
    pub organisational_domain: String,
    /// Exact aligned domain that passed (SPF or DKIM domain).
    pub aligned_domain: String,
    /// Reverse-alias domain the pin is bound to, when applicable.
    pub reverse_alias_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcDecision {
    pub pass: bool,
    pub aligned_via_spf: bool,
    pub aligned_via_dkim: bool,
    /// Policy to apply on failure (p= or sp=, pct-sampled).
    pub policy: DmarcPolicy,
    pub pin_ok: bool,
}

pub fn evaluate_dmarc(
    record: &DmarcRecord,
    input: &DmarcInput,
    public_suffixes: &HashSet<String>,
    pin: Option<&LinkedPin>,
    reverse_alias_domain: Option<&str>,
) -> DmarcDecision {
    let aligned_via_spf = input.spf == AuthOutcome::Pass
        && input
            .spf_domain
            .as_deref()
            .is_some_and(|d| aligned(&input.header_from_domain, d, record.aspf, public_suffixes));
    let aligned_via_dkim = input.dkim == AuthOutcome::Pass
        && input
            .dkim_domain
            .as_deref()
            .is_some_and(|d| aligned(&input.header_from_domain, d, record.adkim, public_suffixes));
    let pass = aligned_via_spf || aligned_via_dkim;

    // Pinning: the domain that aligned must be the pinned one,
    // under the pinned organisational domain, and a reverse alias
    // must belong to the pinned alias domain.
    let pin_ok = match pin {
        None => true,
        Some(pin) => {
            let org = organisational_domain(&input.header_from_domain, public_suffixes);
            let aligned_domain = if aligned_via_dkim {
                input.dkim_domain.as_deref()
            } else if aligned_via_spf {
                input.spf_domain.as_deref()
            } else {
                None
            };
            org.as_deref() == Some(pin.organisational_domain.as_str())
                && aligned_domain.is_some_and(|d| norm(d) == pin.aligned_domain)
                && match (&pin.reverse_alias_domain, reverse_alias_domain) {
                    (Some(expected), Some(actual)) => norm(actual) == *expected,
                    (Some(_), None) => false,
                    _ => true,
                }
        }
    };

    let is_subdomain = norm(&input.header_from_domain) != norm(&input.record_domain);
    let mut policy = if is_subdomain {
        record.subdomain_policy.unwrap_or(record.policy)
    } else {
        record.policy
    };
    // pct sampling: below the threshold the policy is not applied
    // (RFC 7489 §6.3); sampling never upgrades a pass to a fail.
    if input.pct_bucket >= record.pct {
        policy = DmarcPolicy::None;
    }
    DmarcDecision {
        pass: pass && pin_ok,
        aligned_via_spf,
        aligned_via_dkim,
        policy,
        pin_ok,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn psl() -> HashSet<String> {
        ["be", "eu", "example", "co.uk", "github.io"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn record_parsing() {
        let r = parse_dmarc_record(
            "v=DMARC1; p=reject; sp=quarantine; pct=50; adkim=s; aspf=r; rua=mailto:dmarc@rout.be!10m; fo=1; ri=3600",
        )
        .unwrap();
        assert_eq!(r.policy, DmarcPolicy::Reject);
        assert_eq!(r.subdomain_policy, Some(DmarcPolicy::Quarantine));
        assert_eq!(r.pct, 50);
        assert_eq!(r.adkim, AlignmentMode::Strict);
        assert_eq!(r.rua.len(), 1);
        assert!(parse_dmarc_record("p=reject; v=DMARC1").is_err());
        assert!(parse_dmarc_record("v=DMARC1").is_err());
        assert!(parse_dmarc_record("v=DMARC1; p=reject; p=none").is_err());
        assert!(parse_dmarc_record("v=DMARC1; p=reject; pct=101").is_err());
        assert!(parse_dmarc_record("v=DMARC1; p=reject; rua=https://evil.example/x").is_err());
        assert_eq!(
            select_dmarc_record(&["v=DMARC1; p=none".into(), "v=DMARC1; p=reject".into()]),
            Err(DmarcError::MultipleRecords)
        );
    }

    #[test]
    fn organisational_domain_and_alignment() {
        let p = psl();
        assert_eq!(
            organisational_domain("mail.sender.example", &p).as_deref(),
            Some("sender.example")
        );
        assert_eq!(
            organisational_domain("a.b.example.co.uk", &p).as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            organisational_domain("user.github.io", &p).as_deref(),
            Some("user.github.io")
        );
        assert_eq!(organisational_domain("co.uk", &p), None);
        assert!(aligned(
            "sender.example",
            "mail.sender.example",
            AlignmentMode::Relaxed,
            &p
        ));
        assert!(!aligned(
            "sender.example",
            "mail.sender.example",
            AlignmentMode::Strict,
            &p
        ));
        assert!(!aligned(
            "sender.example",
            "sender.example.evil.example",
            AlignmentMode::Relaxed,
            &p
        ));
        assert!(!aligned(
            "a.github.io",
            "b.github.io",
            AlignmentMode::Relaxed,
            &p
        ));
    }

    #[test]
    fn evaluation_pin_and_reverse_alias() {
        let p = psl();
        let record = parse_dmarc_record("v=DMARC1; p=reject; sp=quarantine").unwrap();
        let input = DmarcInput {
            header_from_domain: "mail.sender.example".into(),
            record_domain: "sender.example".into(),
            spf: AuthOutcome::Fail,
            spf_domain: Some("mail.sender.example".into()),
            dkim: AuthOutcome::Pass,
            dkim_domain: Some("sender.example".into()),
            pct_bucket: 0,
        };
        let d = evaluate_dmarc(&record, &input, &p, None, None);
        assert!(d.pass && d.aligned_via_dkim && !d.aligned_via_spf);
        assert_eq!(d.policy, DmarcPolicy::Quarantine); // sp= for subdomain From
                                                       // Pin to dkim domain sender.example + reverse alias domain.
        let pin = LinkedPin {
            organisational_domain: "sender.example".into(),
            aligned_domain: "sender.example".into(),
            reverse_alias_domain: Some("routmail.eu".into()),
        };
        assert!(evaluate_dmarc(&record, &input, &p, Some(&pin), Some("routmail.eu")).pass);
        // Same org domain, different aligned subdomain: RFC relaxed
        // passes, the pin does not.
        let mut shifted = input.clone();
        shifted.dkim_domain = Some("other.sender.example".into());
        let d = evaluate_dmarc(&record, &shifted, &p, Some(&pin), Some("routmail.eu"));
        assert!(!d.pass && !d.pin_ok && d.aligned_via_dkim);
        // Reverse alias replayed under another domain.
        assert!(!evaluate_dmarc(&record, &input, &p, Some(&pin), Some("evil.example")).pass);
        // pct sampling disables policy application, not the result.
        let record50 = parse_dmarc_record("v=DMARC1; p=reject; pct=50").unwrap();
        let mut fail_input = input.clone();
        fail_input.dkim = AuthOutcome::Fail;
        fail_input.pct_bucket = 75;
        let d = evaluate_dmarc(&record50, &fail_input, &p, None, None);
        assert!(!d.pass);
        assert_eq!(d.policy, DmarcPolicy::None);
    }
}
