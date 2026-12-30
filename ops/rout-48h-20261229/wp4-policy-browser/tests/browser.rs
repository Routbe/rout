//! Browser-armour tests. ROUT / Delplanche.
use rout_policy_browser::browser::*;

const SESSION: &str = "__Host-rout-session";

fn h(pairs: &[(&str, &str)]) -> Vec<Header> {
    pairs
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

#[test]
fn mutation_requires_same_origin() {
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        assert!(check_request(method, &h(&[("sec-fetch-site", "same-origin")]), SESSION).is_ok());
        for bad in ["same-site", "cross-site", "none"] {
            assert_eq!(
                check_request(method, &h(&[("sec-fetch-site", bad)]), SESSION),
                Err(ArmourError::MutationNotSameOrigin),
                "{method} {bad}"
            );
        }
        // Missing header on a mutation: fail-closed.
        assert_eq!(
            check_request(method, &h(&[]), SESSION),
            Err(ArmourError::MissingHeader("sec-fetch-site"))
        );
    }
    // Safe methods: cross-site navigation is legitimate; unknown value not.
    assert!(check_request("GET", &h(&[("sec-fetch-site", "cross-site")]), SESSION).is_ok());
    assert!(check_request("GET", &h(&[]), SESSION).is_ok());
    assert_eq!(
        check_request(
            "POST",
            &h(&[("sec-fetch-site", "same-origin;evil")]),
            SESSION
        ),
        Err(ArmourError::BadHeaderValue("sec-fetch-site"))
    );
    // Duplicate Sec-Fetch-Site: rejected, not first-wins.
    assert!(matches!(
        check_request(
            "POST",
            &h(&[
                ("sec-fetch-site", "same-origin"),
                ("Sec-Fetch-Site", "cross-site")
            ]),
            SESSION
        ),
        Err(ArmourError::DuplicateHeader(_))
    ));
}

#[test]
fn duplicate_cookies_rejected() {
    let ok = h(&[
        ("sec-fetch-site", "same-origin"),
        ("cookie", "__Host-rout-session=abc; theme=dark"),
    ]);
    let cookies = check_request("POST", &ok, SESSION).unwrap();
    assert_eq!(cookies.len(), 2);
    // Duplicate name inside one Cookie header (cookie shadowing).
    assert_eq!(
        check_request(
            "POST",
            &h(&[
                ("sec-fetch-site", "same-origin"),
                (
                    "cookie",
                    "__Host-rout-session=abc; __Host-rout-session=evil"
                ),
            ]),
            SESSION
        ),
        Err(ArmourError::DuplicateCookie(SESSION.to_string()))
    );
    // Two Cookie headers.
    assert!(matches!(
        check_request(
            "POST",
            &h(&[
                ("sec-fetch-site", "same-origin"),
                ("cookie", "a=1"),
                ("Cookie", "b=2"),
            ]),
            SESSION
        ),
        Err(ArmourError::DuplicateHeader(_))
    ));
    // Session cookie under a non-__Host- name: shadowing attempt.
    assert!(matches!(
        check_request(
            "POST",
            &h(&[
                ("sec-fetch-site", "same-origin"),
                ("cookie", "session=evil"),
            ]),
            SESSION
        ),
        Err(ArmourError::HostCookieViolation(_))
    ));
    // Malformed pair.
    assert!(parse_cookies("no-equals-sign").is_err());
    assert_eq!(parse_cookies("").unwrap().len(), 0);
}

#[test]
fn host_cookie_prefix_rules() {
    assert!(
        check_set_cookie("__Host-rout-session=abc; Secure; Path=/; HttpOnly; SameSite=Strict")
            .is_ok()
    );
    // Each __Host- requirement individually enforced.
    for bad in [
        "__Host-rout-session=abc; Path=/",            // no Secure
        "__Host-rout-session=abc; Secure; Path=/app", // Path != /
        "__Host-rout-session=abc; Secure",            // no Path
        "__Host-rout-session=abc; Secure; Path=/; Domain=rout.be", // Domain present
    ] {
        assert!(
            matches!(
                check_set_cookie(bad),
                Err(ArmourError::HostCookieViolation(_))
            ),
            "{bad}"
        );
    }
    assert!(check_set_cookie("__Secure-x=1; Secure").is_ok());
    assert!(check_set_cookie("__Secure-x=1").is_err());
    // Configured session cookie name must itself carry __Host-.
    assert!(check_request("GET", &h(&[]), "session").is_err());
}

#[test]
fn response_armour_headers_exact() {
    let mut headers = armour_response_headers();
    headers.push((
        "set-cookie".into(),
        "__Host-rout-session=abc; Secure; Path=/; HttpOnly".into(),
    ));
    assert!(check_response(&headers).is_ok());
    // Weakened COOP, missing COEP, wrong Origin-Agent-Cluster, duplicates.
    let mut weakened = armour_response_headers();
    weakened[0].1 = "same-origin-allow-popups".into();
    assert!(check_response(&weakened).is_err());
    let missing: Vec<Header> = armour_response_headers()
        .into_iter()
        .filter(|(n, _)| n != "cross-origin-embedder-policy")
        .collect();
    assert_eq!(
        check_response(&missing),
        Err(ArmourError::MissingHeader("cross-origin-embedder-policy"))
    );
    let mut wrong_oac = armour_response_headers();
    wrong_oac[3].1 = "?0".into();
    assert!(check_response(&wrong_oac).is_err());
    let mut dup = armour_response_headers();
    dup.push(("cross-origin-resource-policy".into(), "same-origin".into()));
    assert!(matches!(
        check_response(&dup),
        Err(ArmourError::DuplicateHeader(_))
    ));
    // Duplicate Set-Cookie names in one response.
    let mut dup_cookie = armour_response_headers();
    dup_cookie.push(("set-cookie".into(), "__Host-a=1; Secure; Path=/".into()));
    dup_cookie.push(("set-cookie".into(), "__Host-a=2; Secure; Path=/".into()));
    assert!(matches!(
        check_response(&dup_cookie),
        Err(ArmourError::DuplicateCookie(_))
    ));
}

#[test]
fn frontend_manifest_digest_check() {
    let entries = vec![
        ("app.js".to_string(), "a".repeat(64)),
        ("index.html".to_string(), "b".repeat(64)),
    ];
    let pinned = manifest_digest(&entries).unwrap();
    assert!(check_manifest(&entries, &pinned).is_ok());
    // Order-insensitive (canonical sort), content-sensitive.
    let reordered = vec![entries[1].clone(), entries[0].clone()];
    assert!(check_manifest(&reordered, &pinned).is_ok());
    // Compromised frontend swaps one asset digest: mismatch.
    let mut swapped = entries.clone();
    swapped[0].1 = "c".repeat(64);
    assert_eq!(
        check_manifest(&swapped, &pinned),
        Err(ArmourError::ManifestDigestMismatch)
    );
    // Extra injected file: mismatch. Duplicate path / traversal: invalid.
    let mut extra = entries.clone();
    extra.push(("evil.js".to_string(), "d".repeat(64)));
    assert_eq!(
        check_manifest(&extra, &pinned),
        Err(ArmourError::ManifestDigestMismatch)
    );
    let dup = vec![entries[0].clone(), entries[0].clone()];
    assert!(manifest_digest(&dup).is_err());
    for bad_path in ["../secret", "/etc/passwd", "a\\b.js", ""] {
        assert!(
            manifest_digest(&[(bad_path.to_string(), "a".repeat(64))]).is_err(),
            "{bad_path}"
        );
    }
    assert!(manifest_digest(&[("app.js".to_string(), "XYZ".to_string())]).is_err());
    assert!(manifest_digest(&[("app.js".to_string(), "A".repeat(64))]).is_err());
}
