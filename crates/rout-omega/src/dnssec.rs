//! RFC 8901 multi-signer DNSSEC model + RPKI sentinel.
//!
//! Blueprint (full text: `docs/tier-omega-20261230/dnssec-rfc8901-rpki.md`):
//! two independent DNS providers each hold their own ZSK (and optionally
//! KSK), the zone apex publishes the union of both providers' DNSKEYs,
//! each provider signs the full zone including the other's DNSKEYs, and
//! the parent DS set contains a DS for every KSK. CDS/CDNSKEY at the
//! child signal DS updates to the parent (RFC 8078). No provider ever
//! holds the other's private key; losing one provider must not make the
//! zone bogus.
//!
//! This module is the *sentinel*: pure evaluation of observations
//! (collected by a host prober over DoH/DoT from multiple vantage
//! points) into PASS / HOLD / FAIL. It performs no network I/O and
//! authorises no DNS change. FAIL = zone would validate bogus or an
//! announcement is RPKI-invalid. HOLD = do not proceed with a rollover
//! step yet (propagation/TTL/quorum incomplete). Fail-closed: missing
//! or stale observations are never PASS.

/// One provider's published key material as observed at the apex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderKeys {
    /// Provider label, e.g. "infomaniak" / "desec" (labels only).
    pub provider: String,
    /// DNSKEY key tags observed for this provider.
    pub dnskey_tags: Vec<u16>,
    /// Algorithms observed (13 = ECDSAP256SHA256, 15 = Ed25519).
    pub algorithms: Vec<u8>,
    /// Whether this provider's RRSIGs over the apex DNSKEY `RRset` validate
    /// against the union DNSKEY set (host prober result).
    pub signs_union_dnskey: bool,
    /// Seconds until the earliest apex RRSIG expiry observed.
    pub rrsig_seconds_to_expiry: i64,
}

/// Parent-side observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentDs {
    /// DS key tags at the parent.
    pub ds_tags: Vec<u16>,
    /// DS algorithms at the parent.
    pub ds_algorithms: Vec<u8>,
    /// CDS/CDNSKEY at child matches the intended DS set.
    pub cds_matches_intended: bool,
}

/// RPKI route-origin validation state for one announced prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpkiState {
    /// Covered by a ROA authorising this origin ASN.
    Valid,
    /// Covered by a ROA that does NOT authorise this origin/length.
    Invalid,
    /// No ROA covers the prefix.
    NotFound,
}

/// One prefix announcement observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// Prefix label, e.g. "`2001:db8::/48`" (label only, not parsed here).
    pub prefix: String,
    /// Origin ASN observed.
    pub origin_asn: u32,
    /// Validation state from the host's RPKI validator.
    pub state: RpkiState,
    /// Critical prefix (edge/core): `NotFound` is HOLD, not PASS.
    pub critical: bool,
}

/// Sentinel verdict. Ordering is severity: Fail > Hold > Pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// All checks green.
    Pass,
    /// Do not proceed yet; not (yet) bogus.
    Hold,
    /// Bogus/invalid: stop, page, roll back the step in flight.
    Fail,
}

/// Full sentinel report: verdict plus every finding, never just a bool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Worst verdict across findings.
    pub verdict: Verdict,
    /// Human-readable findings, each prefixed <FAIL:/HOLD:/OK>:.
    pub findings: Vec<String>,
}

/// Minimum RRSIG lifetime headroom before a rollover step may proceed.
pub const MIN_RRSIG_HEADROOM_SECONDS: i64 = 7 * 24 * 3600;
/// Algorithms ROUT accepts for new keys (13 ECDSA P-256, 15 Ed25519).
/// RSA (5/7/8/10) and DSA are rejected for new multi-signer keys.
pub const ACCEPTED_ALGORITHMS: [u8; 2] = [13, 15];

/// Evaluate multi-signer DNSSEC observations (RFC 8901 invariants):
/// >=2 providers, each signs the union DNSKEY RRset, every provider KSK
/// > has a parent DS, no DS points at a missing DNSKEY, algorithms in the
/// > accepted set, RRSIG headroom, CDS consistency.
#[must_use]
#[allow(clippy::too_many_lines)] // one finding per invariant, kept linear for audit
pub fn evaluate_dnssec(providers: &[ProviderKeys], parent: &ParentDs) -> Report {
    let mut findings = Vec::new();
    let mut verdict = Verdict::Pass;
    let mut push = |v: Verdict, msg: String, findings: &mut Vec<String>| {
        if v > verdict {
            verdict = v;
        }
        findings.push(msg);
    };

    if providers.len() < 2 {
        push(
            Verdict::Fail,
            format!(
                "FAIL: multi-signer requires >=2 providers, observed {}",
                providers.len()
            ),
            &mut findings,
        );
    }
    let all_tags: Vec<u16> = providers
        .iter()
        .flat_map(|p| p.dnskey_tags.clone())
        .collect();
    for p in providers {
        if p.dnskey_tags.is_empty() {
            push(
                Verdict::Fail,
                format!("FAIL: provider {} publishes no DNSKEY", p.provider),
                &mut findings,
            );
        }
        if !p.signs_union_dnskey {
            push(
                Verdict::Fail,
                format!(
                    "FAIL: provider {} does not sign the union DNSKEY RRset (RFC 8901 model 2 violated; validators pinning its keys go bogus)",
                    p.provider
                ),
                &mut findings,
            );
        }
        for alg in &p.algorithms {
            if !ACCEPTED_ALGORITHMS.contains(alg) {
                push(
                    Verdict::Hold,
                    format!(
                        "HOLD: provider {} uses algorithm {alg}, outside accepted set {ACCEPTED_ALGORITHMS:?}",
                        p.provider
                    ),
                    &mut findings,
                );
            }
        }
        if p.rrsig_seconds_to_expiry < 0 {
            push(
                Verdict::Fail,
                format!("FAIL: provider {} apex RRSIG already expired", p.provider),
                &mut findings,
            );
        } else if p.rrsig_seconds_to_expiry < MIN_RRSIG_HEADROOM_SECONDS {
            push(
                Verdict::Hold,
                format!(
                    "HOLD: provider {} RRSIG headroom {}s < {}s minimum",
                    p.provider, p.rrsig_seconds_to_expiry, MIN_RRSIG_HEADROOM_SECONDS
                ),
                &mut findings,
            );
        }
        // Every provider must be represented in the parent DS set, else
        // its KSK is unanchored and single-provider loss can go bogus.
        if !p.dnskey_tags.iter().any(|t| parent.ds_tags.contains(t)) {
            push(
                Verdict::Fail,
                format!(
                    "FAIL: no parent DS matches any DNSKEY of provider {}",
                    p.provider
                ),
                &mut findings,
            );
        }
    }
    for ds in &parent.ds_tags {
        if !all_tags.contains(ds) {
            push(
                Verdict::Fail,
                format!(
                    "FAIL: parent DS tag {ds} has no matching child DNSKEY (dangling DS = bogus)"
                ),
                &mut findings,
            );
        }
    }
    for alg in &parent.ds_algorithms {
        if !ACCEPTED_ALGORITHMS.contains(alg) {
            push(
                Verdict::Hold,
                format!("HOLD: parent DS algorithm {alg} outside accepted set"),
                &mut findings,
            );
        }
    }
    if !parent.cds_matches_intended {
        push(
            Verdict::Hold,
            "HOLD: child CDS/CDNSKEY does not match intended DS set; parent automation would publish the wrong DS".into(),
            &mut findings,
        );
    }
    if verdict == Verdict::Pass {
        findings.push("OK: multi-signer invariants hold".into());
    }
    Report { verdict, findings }
}

/// Evaluate RPKI announcements: Invalid is always FAIL (hijack or
/// mis-origination), `NotFound` on a critical prefix is HOLD (publish a
/// ROA before relying on it), Valid is OK.
#[must_use]
pub fn evaluate_rpki(announcements: &[Announcement]) -> Report {
    let mut findings = Vec::new();
    let mut verdict = Verdict::Pass;
    if announcements.is_empty() {
        return Report {
            verdict: Verdict::Hold,
            findings: vec!["HOLD: no announcements observed; absence is not PASS".into()],
        };
    }
    for a in announcements {
        match a.state {
            RpkiState::Invalid => {
                verdict = Verdict::Fail;
                findings.push(format!(
                    "FAIL: {} origin AS{} is RPKI-Invalid",
                    a.prefix, a.origin_asn
                ));
            }
            RpkiState::NotFound if a.critical => {
                if verdict < Verdict::Hold {
                    verdict = Verdict::Hold;
                }
                findings.push(format!(
                    "HOLD: critical prefix {} origin AS{} has no covering ROA",
                    a.prefix, a.origin_asn
                ));
            }
            RpkiState::NotFound => findings.push(format!(
                "OK: non-critical {} NotFound (no ROA, accepted)",
                a.prefix
            )),
            RpkiState::Valid => findings.push(format!(
                "OK: {} origin AS{} RPKI-Valid",
                a.prefix, a.origin_asn
            )),
        }
    }
    Report { verdict, findings }
}

/// Combine reports: worst verdict wins, findings concatenated.
#[must_use]
pub fn combine(reports: &[Report]) -> Report {
    let mut verdict = Verdict::Pass;
    let mut findings = Vec::new();
    for r in reports {
        if r.verdict > verdict {
            verdict = r.verdict;
        }
        findings.extend(r.findings.clone());
    }
    if reports.is_empty() {
        verdict = Verdict::Hold;
        findings.push("HOLD: no reports to combine".into());
    }
    Report { verdict, findings }
}
