//! Live external checks for the public host (rout.be) and the admin
//! host (rout.dlp.li). Read-only: DNS-over-HTTPS queries and HTTPS
//! GETs, no redirects followed, nothing mutated. Every probe that
//! errors becomes a FAIL check — an unobserved surface never passes.

use sha2::{Digest, Sha256, Sha512};

use crate::dns::{doh_query, parse_caa, parse_tlsa};
use crate::headers::{judge_headers, Profile};
use crate::net::{HttpResponse, Transport};
use crate::x509::{inspect_leaf, san_covers};
use crate::{hex_encode, Check};

pub struct LiveConfig {
    pub public_host: String,
    pub admin_host: String,
    pub doh_host: String,
    /// Optional deployment-alias host that must answer a hard 421
    /// (for example a `*.vercel.app` alias of the admin deployment).
    pub alias_host: Option<String>,
    pub transport: Transport,
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            public_host: "rout.be".to_string(),
            admin_host: "rout.dlp.li".to_string(),
            doh_host: "cloudflare-dns.com".to_string(),
            alias_host: None,
            transport: Transport::default(),
        }
    }
}

fn registrable_zone(host: &str) -> String {
    // rout.be -> rout.be, rout.dlp.li -> dlp.li. Good enough for the
    // two known hosts; DS/CAA live at the zone apex.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() > 2 {
        labels[labels.len() - 2..].join(".")
    } else {
        host.to_string()
    }
}

fn dns_checks(config: &LiveConfig, host: &str, profile: Profile, checks: &mut Vec<Check>) {
    let zone = registrable_zone(host);
    let query = |name: &str, record_type: &str| {
        doh_query(&config.transport, &config.doh_host, name, record_type)
    };

    let mut host_ad = false;
    match query(host, "A") {
        Ok(answer) if !answer.records.is_empty() => {
            host_ad = answer.ad;
            checks.push(Check::pass(
                format!("dns:{host}:a"),
                format!("{} (AD={})", answer.records.join(", "), answer.ad),
            ));
        }
        Ok(answer) => checks.push(Check::fail(
            format!("dns:{host}:a"),
            format!("no A records (rcode {})", answer.status),
        )),
        Err(e) => checks.push(Check::fail(format!("dns:{host}:a"), e)),
    }

    match query(host, "AAAA") {
        Ok(answer) if answer.records.iter().any(|r| r.contains(':')) => checks.push(Check::pass(
            format!("dns:{host}:aaaa"),
            answer.records.join(", "),
        )),
        Ok(_) => checks.push(Check::warn(
            format!("dns:{host}:aaaa"),
            "no AAAA record (no native IPv6; known gap until Phase 5 dual-stack)",
        )),
        Err(e) => checks.push(Check::fail(format!("dns:{host}:aaaa"), e)),
    }

    // DNSSEC: DS at the zone apex plus the resolver AD bit on the
    // host itself. The admin host is a CNAME into Vercel DNS, so AD
    // is expected false there today: warn with the reason, while the
    // public zone must validate.
    let ds = query(&zone, "DS");
    match ds {
        Ok(answer) if !answer.records.is_empty() => {
            if host_ad {
                checks.push(Check::pass(
                    format!("dns:{host}:dnssec"),
                    format!("DS present at {zone}, resolver AD=true (resolver-validated, not self-validated)"),
                ));
            } else if profile == Profile::Admin {
                checks.push(Check::warn(
                    format!("dns:{host}:dnssec"),
                    format!("DS present at {zone} but AD=false for {host} (CNAME into unsigned provider DNS; known gap)"),
                ));
            } else {
                checks.push(Check::fail(
                    format!("dns:{host}:dnssec"),
                    format!("DS present at {zone} but resolver AD=false for {host}"),
                ));
            }
        }
        Ok(_) => checks.push(Check::fail(
            format!("dns:{host}:dnssec"),
            format!("no DS record at zone apex {zone}"),
        )),
        Err(e) => checks.push(Check::fail(format!("dns:{host}:dnssec"), e)),
    }

    // CAA: at the host (provider may publish there) or the zone apex.
    let mut caa_records = Vec::new();
    let mut caa_source = String::new();
    for name in [host.to_string(), zone.clone()] {
        if let Ok(answer) = query(&name, "CAA") {
            let parsed: Vec<_> = answer
                .records
                .iter()
                .filter_map(|r| parse_caa(r).ok())
                .collect();
            if !parsed.is_empty() {
                caa_records = parsed;
                caa_source = name;
                break;
            }
        }
    }
    if caa_records.is_empty() {
        checks.push(Check::fail(
            format!("dns:{host}:caa"),
            format!("no CAA records at {host} or {zone}"),
        ));
    } else {
        let issuers: Vec<&str> = caa_records
            .iter()
            .filter(|c| c.tag == "issue" || c.tag == "issuewild")
            .map(|c| c.value.as_str())
            .collect();
        let pinned = caa_records
            .iter()
            .any(|c| c.value.contains("accounturi=") && c.value.contains("validationmethods="));
        if issuers.is_empty() {
            checks.push(Check::fail(
                format!("dns:{host}:caa"),
                format!("CAA at {caa_source} has no issue/issuewild"),
            ));
        } else if pinned {
            checks.push(Check::pass(
                format!("dns:{host}:caa"),
                format!(
                    "CAA at {caa_source} account/method-pinned: {}",
                    issuers.join(", ")
                ),
            ));
        } else {
            checks.push(Check::warn(
                format!("dns:{host}:caa"),
                format!(
                    "CAA at {caa_source} not accounturi/validationmethods-pinned: {}",
                    issuers.join(", ")
                ),
            ));
        }
    }
}

/// DANE: TLSA at `_443._tcp.<host>`. Absent is the known gap (warn);
/// present but not matching the observed leaf is a failure. When the
/// leaf came through a custom CA (intercepting proxy) a mismatch is
/// not origin evidence, so it warns instead of failing — and a match
/// would not be a pass either.
fn dane_check(
    config: &LiveConfig,
    host: &str,
    leaf_der: Option<&[u8]>,
    custom_ca: bool,
    checks: &mut Vec<Check>,
) {
    let name = format!("_443._tcp.{host}");
    match doh_query(&config.transport, &config.doh_host, &name, "TLSA") {
        Ok(answer) if answer.records.is_empty() => checks.push(Check::warn(
            format!("dns:{host}:dane"),
            format!(
                "no TLSA at {name} (rcode {}; DANE not deployed, known gap)",
                answer.status
            ),
        )),
        Ok(answer) => {
            let Some(leaf) = leaf_der else {
                checks.push(Check::fail(
                    format!("dns:{host}:dane"),
                    "TLSA present but leaf unobserved; cannot verify",
                ));
                return;
            };
            let leaf_info = match inspect_leaf(leaf) {
                Ok(info) => info,
                Err(e) => {
                    checks.push(Check::fail(format!("dns:{host}:dane"), e));
                    return;
                }
            };
            let mut matched = false;
            let mut details = Vec::new();
            for record in &answer.records {
                match parse_tlsa(record) {
                    Ok(tlsa) => {
                        let candidate = match (tlsa.selector, tlsa.matching_type) {
                            (0, 0) => Some(hex_encode(leaf)),
                            (0, 1) => Some(hex_encode(&Sha256::digest(leaf))),
                            (0, 2) => Some(hex_encode(&Sha512::digest(leaf))),
                            (1, 0) => Some(hex_encode(&leaf_info.spki_der)),
                            (1, 1) => Some(hex_encode(&Sha256::digest(&leaf_info.spki_der))),
                            (1, 2) => Some(hex_encode(&Sha512::digest(&leaf_info.spki_der))),
                            _ => None,
                        };
                        match candidate {
                            Some(candidate) if candidate == tlsa.data_hex => matched = true,
                            Some(_) => details.push(format!(
                                "TLSA {} {} {} does not match leaf",
                                tlsa.usage, tlsa.selector, tlsa.matching_type
                            )),
                            None => details.push(format!(
                                "unsupported TLSA selector/matching {} {}",
                                tlsa.selector, tlsa.matching_type
                            )),
                        }
                    }
                    Err(e) => details.push(e),
                }
            }
            if matched && !custom_ca {
                checks.push(Check::pass(
                    format!("dns:{host}:dane"),
                    "TLSA matches leaf/SPKI",
                ));
            } else if custom_ca {
                checks.push(Check::warn(
                    format!("dns:{host}:dane"),
                    "TLSA present but leaf seen via custom CA (proxy); not origin proof",
                ));
            } else {
                checks.push(Check::fail(
                    format!("dns:{host}:dane"),
                    format!("TLSA present, no match: {}", details.join("; ")),
                ));
            }
        }
        Err(e) => checks.push(Check::fail(format!("dns:{host}:dane"), e)),
    }
}

fn tls_checks(host: &str, response: &HttpResponse, checks: &mut Vec<Check>) {
    let tls = &response.tls;
    if tls.version.contains("TLSv1_3") {
        checks.push(Check::pass(
            format!("tls:{host}:version"),
            format!("{} {}", tls.version, tls.cipher),
        ));
    } else if tls.version.contains("TLSv1_2") {
        checks.push(Check::warn(
            format!("tls:{host}:version"),
            format!("{} {} (TLS 1.3 expected)", tls.version, tls.cipher),
        ));
    } else {
        checks.push(Check::fail(
            format!("tls:{host}:version"),
            format!("{} {}", tls.version, tls.cipher),
        ));
    }

    match inspect_leaf(&tls.leaf_der) {
        Ok(leaf) => {
            if san_covers(&leaf.san_dns, host) {
                checks.push(Check::pass(
                    format!("tls:{host}:san"),
                    format!("SAN covers {host}: {}", leaf.san_dns.join(", ")),
                ));
            } else {
                checks.push(Check::fail(
                    format!("tls:{host}:san"),
                    format!("SAN does not cover {host}: {}", leaf.san_dns.join(", ")),
                ));
            }
            match crate::now_unix() {
                Ok(now) => {
                    let days_left = (leaf.not_after_unix - now) / 86400;
                    if now < leaf.not_before_unix || now > leaf.not_after_unix {
                        checks.push(Check::fail(
                            format!("tls:{host}:expiry"),
                            format!("leaf outside validity window ({days_left} days left)"),
                        ));
                    } else if days_left < 14 {
                        checks.push(Check::warn(
                            format!("tls:{host}:expiry"),
                            format!("leaf expires in {days_left} days"),
                        ));
                    } else {
                        checks.push(Check::pass(
                            format!("tls:{host}:expiry"),
                            format!("leaf valid, {days_left} days left"),
                        ));
                    }
                }
                Err(e) => checks.push(Check::fail(format!("tls:{host}:expiry"), e)),
            }
            let issuer = leaf
                .issuer_cn
                .clone()
                .or(leaf.issuer_o.clone())
                .unwrap_or_else(|| "unknown".to_string());
            if tls.custom_ca {
                checks.push(Check::warn(
                    format!("tls:{host}:origin-proof"),
                    format!(
                        "leaf issuer {issuer:?} seen via custom CA{}; not origin proof, re-run unproxied",
                        if tls.via_proxy { " + CONNECT proxy" } else { "" }
                    ),
                ));
            } else {
                checks.push(Check::pass(
                    format!("tls:{host}:origin-proof"),
                    format!("leaf issuer {issuer:?}, webpki-validated chain"),
                ));
            }
        }
        Err(e) => checks.push(Check::fail(format!("tls:{host}:leaf"), e)),
    }
}

fn get_or_fail(
    config: &LiveConfig,
    host: &str,
    path: &str,
    checks: &mut Vec<Check>,
) -> Option<HttpResponse> {
    match config.transport.get(
        host,
        path,
        None,
        "text/html,application/json;q=0.9,*/*;q=0.8",
    ) {
        Ok(response) => Some(response),
        Err(e) => {
            checks.push(Check::fail(format!("http:{host}{path}"), e));
            None
        }
    }
}

fn public_checks(config: &LiveConfig, checks: &mut Vec<Check>) {
    let host = &config.public_host;
    dns_checks(config, host, Profile::Public, checks);

    let mut leaf: Option<(Vec<u8>, bool)> = None;
    for path in [
        "/",
        "/auth/login",
        "/api/health",
        "/.well-known/security.txt",
    ] {
        if let Some(response) = get_or_fail(config, host, path, checks) {
            if leaf.is_none() {
                leaf = Some((response.tls.leaf_der.clone(), response.tls.custom_ca));
                tls_checks(host, &response, checks);
            }
            if response.status == 200 {
                checks.push(Check::pass(
                    format!("http:{host}{path}:status"),
                    "200".to_string(),
                ));
            } else {
                checks.push(Check::fail(
                    format!("http:{host}{path}:status"),
                    format!("HTTP {}, expected 200", response.status),
                ));
            }
            judge_headers(Profile::Public, &format!("{host}{path}"), &response, checks);
            if path == "/api/health" {
                judge_health(host, &response, checks);
            }
            if path == "/.well-known/security.txt" {
                judge_security_txt(host, &response, checks);
            }
        }
    }

    // Admin isolation on the public host: admin surfaces must 404.
    for path in ["/admin", "/api/admin", "/api/admin/users"] {
        if let Some(response) = get_or_fail(config, host, path, checks) {
            if response.status == 404 {
                checks.push(Check::pass(
                    format!("isolation:{host}{path}"),
                    "404 on public host (admin surface absent)",
                ));
            } else {
                checks.push(Check::fail(
                    format!("isolation:{host}{path}"),
                    format!("HTTP {} on public host, expected 404", response.status),
                ));
            }
            judge_headers(Profile::Public, &format!("{host}{path}"), &response, checks);
        }
    }

    // Unknown path must 404 with the same header set.
    if let Some(response) = get_or_fail(config, host, "/rout-verify-nonexistent", checks) {
        if response.status == 404 {
            checks.push(Check::pass(format!("http:{host}:unknown-404"), "404"));
        } else {
            checks.push(Check::fail(
                format!("http:{host}:unknown-404"),
                format!("HTTP {}, expected 404", response.status),
            ));
        }
        judge_headers(
            Profile::Public,
            &format!("{host}/rout-verify-nonexistent"),
            &response,
            checks,
        );
    }

    match &leaf {
        Some((der, custom_ca)) => dane_check(config, host, Some(der), *custom_ca, checks),
        None => checks.push(Check::fail(
            format!("dns:{host}:dane"),
            "leaf unobserved; DANE cannot be judged",
        )),
    }
}

fn judge_health(host: &str, response: &HttpResponse, checks: &mut Vec<Check>) {
    // Exact schema: status, latency_ms, schema — extra fields leak.
    match serde_json::from_slice::<serde_json::Value>(&response.body) {
        Ok(value) => {
            let mut keys: Vec<&str> = value
                .as_object()
                .map(|o| o.keys().map(|k| k.as_str()).collect())
                .unwrap_or_default();
            keys.sort();
            let status_ok = matches!(
                value.get("status").and_then(|s| s.as_str()),
                Some("operational") | Some("degraded")
            );
            if keys == ["latency_ms", "schema", "status"] && status_ok {
                checks.push(Check::pass(
                    format!("http:{host}/api/health:schema"),
                    "exact health schema, no extra fields",
                ));
            } else {
                checks.push(Check::fail(
                    format!("http:{host}/api/health:schema"),
                    format!("health keys {keys:?}, status_ok={status_ok}"),
                ));
            }
        }
        Err(e) => checks.push(Check::fail(
            format!("http:{host}/api/health:schema"),
            format!("health body not JSON: {e}"),
        )),
    }
}

fn judge_security_txt(host: &str, response: &HttpResponse, checks: &mut Vec<Check>) {
    let body = String::from_utf8_lossy(&response.body);
    let has_contact = body
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("contact:"));
    let has_expires = body
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("expires:"));
    let canonical_ok = body
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("canonical:") && l.contains(host));
    let signed = body.contains("BEGIN PGP SIGNED MESSAGE");
    if has_contact && has_expires && canonical_ok {
        if signed {
            checks.push(Check::pass(
                format!("http:{host}:security-txt"),
                "RFC 9116 fields present, PGP-signed",
            ));
        } else {
            checks.push(Check::warn(
                format!("http:{host}:security-txt"),
                "RFC 9116 fields present but unsigned (known gap)",
            ));
        }
    } else {
        checks.push(Check::fail(
            format!("http:{host}:security-txt"),
            format!("contact={has_contact} expires={has_expires} canonical={canonical_ok}"),
        ));
    }
}

fn admin_checks(config: &LiveConfig, checks: &mut Vec<Check>) {
    let host = &config.admin_host;
    dns_checks(config, host, Profile::Admin, checks);

    let mut leaf: Option<(Vec<u8>, bool)> = None;
    // Every unauthenticated admin path must redirect to the same-host
    // sign-in; health/security.txt/OIDC metadata must not leak.
    for path in [
        "/",
        "/auth/login",
        "/api/health",
        "/.well-known/security.txt",
        "/.well-known/openid-configuration",
        "/rout-verify-nonexistent",
    ] {
        if let Some(response) = get_or_fail(config, host, path, checks) {
            if leaf.is_none() {
                leaf = Some((response.tls.leaf_der.clone(), response.tls.custom_ca));
                tls_checks(host, &response, checks);
            }
            let location = response.header("location").unwrap_or_default();
            let sign_in_redirect = response.status == 302
                && (location.starts_with("/auth/sign-in")
                    || location.starts_with(&format!("https://{host}/auth/sign-in")));
            if sign_in_redirect {
                checks.push(Check::pass(
                    format!("isolation:{host}{path}"),
                    format!("302 to same-host sign-in ({location})"),
                ));
            } else {
                checks.push(Check::fail(
                    format!("isolation:{host}{path}"),
                    format!(
                        "HTTP {} location {location:?}, expected 302 to same-host /auth/sign-in",
                        response.status
                    ),
                ));
            }
            judge_headers(Profile::Admin, &format!("{host}{path}"), &response, checks);
        }
    }

    // Alias host must answer a hard 421 (admin answers only its exact
    // host). Without a configured alias this is an honest warning,
    // never a pass.
    match &config.alias_host {
        Some(alias) => match config.transport.get(alias, "/", None, "text/html") {
            Ok(response) => {
                if response.status == 421 {
                    checks.push(Check::pass(
                        format!("isolation:alias:{alias}"),
                        "hard 421 on alias host",
                    ));
                } else {
                    checks.push(Check::fail(
                        format!("isolation:alias:{alias}"),
                        format!("HTTP {} on alias host, expected 421", response.status),
                    ));
                }
                judge_headers(Profile::Admin, &format!("{alias}/"), &response, checks);
            }
            Err(e) => checks.push(Check::fail(format!("isolation:alias:{alias}"), e)),
        },
        None => checks.push(Check::warn(
            "isolation:alias",
            "no --alias-host configured; 421 alias behaviour unobserved (pass the deployment alias to verify)",
        )),
    }

    match &leaf {
        Some((der, custom_ca)) => dane_check(config, host, Some(der), *custom_ca, checks),
        None => checks.push(Check::fail(
            format!("dns:{host}:dane"),
            "leaf unobserved; DANE cannot be judged",
        )),
    }
}

/// Run all live checks. Never panics on network input; every failure
/// is a FAIL check in the returned list.
pub fn run_live(config: &LiveConfig) -> Vec<Check> {
    let mut checks = Vec::new();
    public_checks(config, &mut checks);
    admin_checks(config, &mut checks);
    checks
}
