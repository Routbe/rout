//! Pure header judgement, mirroring `docs/security/COMPLIANCE-GATE.md`:
//! the same header set on every required path whatever the status
//! code, COEP enforced everywhere on the admin host (report-only
//! anywhere fails there), X-Robots-Tag noindex/nofollow/noarchive on
//! every admin response. Known public gaps (COEP report-only outside
//! auth, `style-src-attr 'unsafe-inline'`) are warnings, never passes.

use crate::net::HttpResponse;
use crate::Check;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Public,
    Admin,
}

fn csp_directive<'a>(csp: &'a str, name: &str) -> Option<&'a str> {
    csp.split(';').map(str::trim).find_map(|directive| {
        let (directive_name, rest) = directive.split_once(' ')?;
        if directive_name == name {
            Some(rest.trim())
        } else {
            None
        }
    })
}

/// Judge the security headers of one response. `label` is
/// `host path` for check ids/details.
pub fn judge_headers(
    profile: Profile,
    label: &str,
    response: &HttpResponse,
    checks: &mut Vec<Check>,
) {
    let id = |name: &str| format!("headers:{label}:{name}");

    // CSP: nonce + strict-dynamic, no unsafe-inline/eval in script-src,
    // object-src 'none', base-uri 'self', Trusted Types enforced with
    // named policies only (a default policy would be a blind pass).
    match response.header("content-security-policy") {
        None => checks.push(Check::fail(id("csp"), "no Content-Security-Policy")),
        Some(csp) => {
            let script = csp_directive(&csp, "script-src").unwrap_or("");
            let mut problems = Vec::new();
            if script.contains("'unsafe-inline'") {
                problems.push("script-src has 'unsafe-inline'");
            }
            if script.contains("'unsafe-eval'") {
                problems.push("script-src has 'unsafe-eval'");
            }
            if !script.contains("'strict-dynamic'") {
                problems.push("script-src lacks 'strict-dynamic'");
            }
            if !script.contains("'nonce-") {
                problems.push("script-src lacks a nonce");
            }
            if csp_directive(&csp, "object-src") != Some("'none'") {
                problems.push("object-src is not 'none'");
            }
            if csp_directive(&csp, "base-uri") != Some("'self'") {
                problems.push("base-uri is not 'self'");
            }
            if problems.is_empty() {
                checks.push(Check::pass(
                    id("csp"),
                    "nonce + strict-dynamic, no unsafe script",
                ));
            } else {
                checks.push(Check::fail(id("csp"), problems.join("; ")));
            }

            // Known residue, tracked honestly until it is gone.
            let style_attr = csp_directive(&csp, "style-src-attr").unwrap_or("");
            if style_attr.contains("'unsafe-inline'") {
                checks.push(Check::warn(
                    id("csp-style-attr"),
                    "style-src-attr still allows 'unsafe-inline' (known residue)",
                ));
            }

            let tt = csp_directive(&csp, "trusted-types").unwrap_or("");
            let require_tt = csp_directive(&csp, "require-trusted-types-for")
                .map(|v| v.contains("'script'"))
                .unwrap_or(false);
            if !require_tt {
                checks.push(Check::fail(
                    id("trusted-types"),
                    "require-trusted-types-for 'script' missing",
                ));
            } else if tt.split_whitespace().any(|p| p == "default") {
                checks.push(Check::fail(
                    id("trusted-types"),
                    "a default Trusted Types policy exists",
                ));
            } else if tt.is_empty() {
                checks.push(Check::fail(
                    id("trusted-types"),
                    "no named Trusted Types policies",
                ));
            } else {
                checks.push(Check::pass(
                    id("trusted-types"),
                    format!("named policies only: {tt}"),
                ));
            }
        }
    }

    match response.header("strict-transport-security") {
        Some(hsts) => {
            let max_age: u64 = hsts
                .split(';')
                .map(str::trim)
                .find_map(|p| p.strip_prefix("max-age="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if max_age >= 31_536_000
                && hsts.contains("includeSubDomains")
                && hsts.contains("preload")
            {
                checks.push(Check::pass(id("hsts"), hsts));
            } else {
                checks.push(Check::fail(id("hsts"), format!("weak HSTS: {hsts}")));
            }
        }
        None => checks.push(Check::fail(id("hsts"), "no Strict-Transport-Security")),
    }

    for (header, expected) in [
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ] {
        match response.header(header) {
            Some(value) if value == expected => {
                checks.push(Check::pass(id(header), value));
            }
            Some(value) => {
                checks.push(Check::fail(
                    id(header),
                    format!("{value:?}, expected {expected:?}"),
                ));
            }
            None => checks.push(Check::fail(id(header), format!("missing {header}"))),
        }
    }

    // COEP: enforced on admin everywhere; on public, enforced on auth
    // paths and report-only elsewhere is the known warning.
    let coep = response.header("cross-origin-embedder-policy");
    let coep_ro = response.header("cross-origin-embedder-policy-report-only");
    match profile {
        Profile::Admin => {
            if coep.as_deref() == Some("require-corp") {
                checks.push(Check::pass(id("coep"), "require-corp enforced"));
            } else {
                checks.push(Check::fail(
                    id("coep"),
                    format!("admin COEP not enforced (enforced={coep:?}, report-only={coep_ro:?})"),
                ));
            }
        }
        Profile::Public => {
            if coep.as_deref() == Some("require-corp") {
                checks.push(Check::pass(id("coep"), "require-corp enforced"));
            } else if coep_ro
                .as_deref()
                .map(|v| v.starts_with("require-corp"))
                .unwrap_or(false)
            {
                checks.push(Check::warn(
                    id("coep"),
                    "COEP report-only on public path (known gap)",
                ));
            } else {
                checks.push(Check::fail(id("coep"), "no COEP enforced or report-only"));
            }
        }
    }

    // X-Robots-Tag: admin must carry the full stamp on every response.
    if profile == Profile::Admin {
        match response.header("x-robots-tag") {
            Some(value)
                if value.contains("noindex")
                    && value.contains("nofollow")
                    && value.contains("noarchive") =>
            {
                checks.push(Check::pass(id("x-robots-tag"), value));
            }
            other => checks.push(Check::fail(
                id("x-robots-tag"),
                format!("admin X-Robots-Tag incomplete: {other:?}"),
            )),
        }
    }

    match response.header("permissions-policy") {
        Some(value) => {
            let lowered = value.to_ascii_lowercase();
            if lowered.contains("camera=()") && lowered.contains("microphone=()") {
                checks.push(Check::pass(id("permissions-policy"), value));
            } else {
                checks.push(Check::warn(
                    id("permissions-policy"),
                    format!("camera/microphone not both off: {value}"),
                ));
            }
        }
        None => checks.push(Check::fail(
            id("permissions-policy"),
            "missing Permissions-Policy",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::TlsInfo;
    use crate::Status;

    fn response(headers: Vec<(&str, &str)>) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: headers
                .into_iter()
                .map(|(n, v)| (n.into(), v.into()))
                .collect(),
            body: Vec::new(),
            tls: TlsInfo {
                version: "TLSv1_3".into(),
                cipher: "TLS13_AES_256_GCM_SHA384".into(),
                alpn: None,
                leaf_der: Vec::new(),
                custom_ca: false,
                via_proxy: false,
            },
        }
    }

    fn good_headers() -> Vec<(&'static str, &'static str)> {
        vec![
            ("content-security-policy", "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'self'; require-trusted-types-for 'script'; trusted-types rout-svg rout-style"),
            ("strict-transport-security", "max-age=63072000; includeSubDomains; preload"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("cross-origin-embedder-policy", "require-corp"),
            ("x-robots-tag", "noindex, nofollow, noarchive"),
            ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
        ]
    }

    #[test]
    fn admin_good_response_passes() {
        let mut checks = Vec::new();
        judge_headers(
            Profile::Admin,
            "rout.dlp.li /",
            &response(good_headers()),
            &mut checks,
        );
        assert!(
            checks.iter().all(|c| c.status == Status::Pass),
            "{checks:?}"
        );
    }

    #[test]
    fn admin_report_only_coep_and_missing_robots_fail() {
        let mut headers = good_headers();
        headers.retain(|(n, _)| *n != "cross-origin-embedder-policy" && *n != "x-robots-tag");
        headers.push(("cross-origin-embedder-policy-report-only", "require-corp"));
        let mut checks = Vec::new();
        judge_headers(
            Profile::Admin,
            "rout.dlp.li /",
            &response(headers),
            &mut checks,
        );
        let fails: Vec<&str> = checks
            .iter()
            .filter(|c| c.status == Status::Fail)
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(fails.len(), 2, "{checks:?}");
    }

    #[test]
    fn unsafe_csp_and_default_tt_policy_fail() {
        let mut headers = good_headers();
        headers[0] = (
            "content-security-policy",
            "script-src 'unsafe-inline'; trusted-types default; require-trusted-types-for 'script'",
        );
        let mut checks = Vec::new();
        judge_headers(
            Profile::Public,
            "rout.be /",
            &response(headers),
            &mut checks,
        );
        assert!(checks.iter().filter(|c| c.status == Status::Fail).count() >= 2);
    }
}
