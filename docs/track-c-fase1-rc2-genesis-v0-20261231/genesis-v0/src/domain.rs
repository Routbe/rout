#![forbid(unsafe_code)]
//! Cross-domain share-custody policy (critical tightening).
//!
//! INVARIANT: no machine, sandbox, or agent may generate or
//! possess >= 2 FROST shares. Each of the 3 shares lives in a
//! distinct trust domain ("leg"):
//!   leg 1: GitHub OIDC / SLSA builder domain
//!   leg 2: independent second build / EU-KMS domain
//!   leg 3: owner device enclave (TPM / WebAuthn / StrongBox),
//!          outside any sandbox, OWNER-ONLY
//! A sandbox/agent domain is FORBIDDEN as share holder. If any
//! required leg is not really available, Genesis is
//! BLOCKED / OWNER-ONLY — a local simulation must never be
//! labelled genesis, and provenance must say so.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegKind {
    GithubOidcSlsa,
    IndependentBuildEuKms,
    OwnerDeviceEnclave,
    /// Forbidden as share holder; exists so it can be refused.
    SandboxAgent,
}
#[derive(Debug, Clone)]
pub struct LegAttestation {
    pub leg: LegKind,
    /// Distinct domain identifier (e.g. OIDC issuer+repo,
    /// KMS key ARN-equivalent, enclave attestation id).
    pub domain_id: String,
    pub participant_id: u64, // 1..=3
    /// Shares this domain generated/possesses. Must be exactly 1.
    pub shares_held: u8,
    /// Real availability evidence present (not simulation).
    pub really_available: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GenesisStatus {
    /// All 3 cross-domain legs really available and policy-clean.
    ReadyCrossDomain,
    /// Honest stop: missing/forbidden leg. Owner action required.
    BlockedOwnerOnly,
}

pub fn validate_genesis(legs: &[LegAttestation]) -> Result<GenesisStatus, String> {
    if legs.len() != 3 {
        return Ok(GenesisStatus::BlockedOwnerOnly);
    }
    let mut ids = Vec::new();
    let mut domains: Vec<&str> = Vec::new();
    let mut kinds = Vec::new();
    for l in legs {
        if l.leg == LegKind::SandboxAgent {
            return Err("sandbox/agent domain forbidden as share holder".into());
        }
        if l.shares_held != 1 {
            return Err(format!(
                "domain {} holds {} shares: >=2 in one domain refused, 0 is not a leg",
                l.domain_id, l.shares_held
            ));
        }
        if !(1..=3).contains(&l.participant_id) || ids.contains(&l.participant_id) {
            return Err("participant ids must be distinct 1..=3".into());
        }
        if domains.contains(&l.domain_id.as_str()) {
            return Err(format!("domain {} reused for two shares", l.domain_id));
        }
        if kinds.contains(&l.leg) {
            return Err("two legs of same kind: not cross-domain".into());
        }
        ids.push(l.participant_id);
        domains.push(&l.domain_id);
        kinds.push(l.leg);
    }
    for required in [
        LegKind::GithubOidcSlsa,
        LegKind::IndependentBuildEuKms,
        LegKind::OwnerDeviceEnclave,
    ] {
        if !kinds.contains(&required) {
            return Ok(GenesisStatus::BlockedOwnerOnly);
        }
    }
    if legs.iter().any(|l| !l.really_available) {
        return Ok(GenesisStatus::BlockedOwnerOnly);
    }
    Ok(GenesisStatus::ReadyCrossDomain)
}

/// Availability as observable from inside a sandbox/CI today.
/// GitHub OIDC: only inside GitHub Actions with id-token grant.
/// EU-KMS: no credential present here -> unavailable.
/// Owner enclave: by definition outside sandbox -> OWNER-ONLY.
pub fn observed_leg_availability() -> Vec<(LegKind, bool, &'static str)> {
    let gh = std::env::var("GITHUB_ACTIONS").is_ok()
        && std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL").is_ok();
    vec![
        (
            LegKind::GithubOidcSlsa,
            gh,
            if gh {
                "OIDC token endpoint present in this CI job"
            } else {
                "not in GitHub Actions with id-token grant"
            },
        ),
        (
            LegKind::IndependentBuildEuKms,
            false,
            "no EU-KMS credential/domain available to sandbox: BLOCKED",
        ),
        (
            LegKind::OwnerDeviceEnclave,
            false,
            "owner device enclave outside sandbox: OWNER-ONLY",
        ),
    ]
}
