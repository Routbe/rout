import { describe, expect, it } from "vitest";
import {
  evaluateCompliance,
  gateVerdict,
  healthProblems,
  REQUIRED_PATHS,
  securityTxtProblems,
  type ComplianceObservation,
  type ObservedResponse,
} from "./compliance-gate";

const GOOD_CSP =
  "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; require-trusted-types-for 'script'; trusted-types rout-worker; report-to csp";

function headers(overrides: Record<string, string> = {}): Record<string, string> {
  return {
    "content-security-policy": GOOD_CSP,
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "SAMEORIGIN",
    "permissions-policy":
      "camera=(), microphone=(), publickey-credentials-get=(self), publickey-credentials-create=(self)",
    ...overrides,
  };
}

const SECURITY_TXT = [
  "-----BEGIN PGP SIGNED MESSAGE-----",
  "Hash: SHA256",
  "",
  "Contact: mailto:hallo@rout.be",
  "Expires: 2027-06-12T00:00:00.000Z",
  "Canonical: https://rout.be/.well-known/security.txt",
  "Policy: https://rout.be/security",
  "Encryption: https://rout.be/.well-known/pgp-key.txt",
  "-----BEGIN PGP SIGNATURE-----",
  "fixture",
  "-----END PGP SIGNATURE-----",
].join("\n");

function response(path: string, overrides: Partial<ObservedResponse> = {}): ObservedResponse {
  return {
    path,
    status: path === "/compliance-gate-nonexistent-path" ? 404 : 200,
    headers: headers(),
    body:
      path === "/.well-known/security.txt"
        ? SECURITY_TXT
        : path === "/api/health"
          ? JSON.stringify({ status: "operational", latency_ms: 12, schema: "0320" })
          : undefined,
    ...overrides,
  };
}

function pinnacleObservation(): ComplianceObservation {
  return {
    host: "rout.be",
    observedAt: "2026-12-13T00:00:00.000Z",
    responses: REQUIRED_PATHS.map((p) => response(p)),
    tls: {
      protocol: "TLSv1.3",
      keyType: "ec",
      namedCurve: "secp384r1",
      validFrom: "2026-12-13T00:00:00.000Z",
      validTo: "2026-12-19T00:00:00.000Z",
      subjectAltNames: ["rout.be", "www.rout.be"],
      issuer: "Fixture CA",
      negotiatedGroup: "X25519MLKEM768",
    },
    dns: {
      a: ["192.0.2.1"],
      aaaa: ["2001:db8::1"],
      caa: [
        '0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1; validationmethods=dns-01"',
      ],
      dnssecValidated: true,
      dsPresent: true,
    },
  };
}

/** What rout.be on Vercel looks like today: headers strong, edge gaps open. */
function currentObservation(): ComplianceObservation {
  const obs = pinnacleObservation();
  obs.responses = REQUIRED_PATHS.map((p) =>
    response(p, {
      headers: headers({
        "cross-origin-embedder-policy": "",
        "cross-origin-embedder-policy-report-only": 'require-corp; report-to="coep"',
      }),
      body:
        p === "/.well-known/security.txt"
          ? SECURITY_TXT.replace("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n", "")
              .replace(/-----BEGIN PGP SIGNATURE-----[\s\S]*$/, "")
              .replace("Encryption: https://rout.be/.well-known/pgp-key.txt\n", "")
          : p === "/api/health"
            ? JSON.stringify({ status: "operational", latency_ms: 12, schema: "0320" })
            : undefined,
    }),
  );
  // Auth surface enforces COEP already today.
  const auth = obs.responses.find((r) => r.path === "/auth/login")!;
  auth.headers = headers();
  obs.tls = {
    ...obs.tls!,
    keyType: "ec",
    namedCurve: "prime256v1",
    validFrom: "2026-11-01T00:00:00.000Z",
    validTo: "2027-01-30T00:00:00.000Z",
    negotiatedGroup: null,
  };
  obs.dns = { a: ["192.0.2.1"], aaaa: [], caa: [], dnssecValidated: false, dsPresent: false };
  return obs;
}

describe("compliance gate", () => {
  it("pinnacle fixture passes every check", () => {
    const checks = evaluateCompliance(pinnacleObservation(), "pinnacle");
    expect(checks.filter((c) => c.status !== "pass")).toEqual([]);
    expect(gateVerdict(checks)).toBe("pass");
  });

  it("today's shape passes current with warnings, fails pinnacle", () => {
    const current = evaluateCompliance(currentObservation(), "current");
    expect(gateVerdict(current)).toBe("pass");
    expect(current.filter((c) => c.status === "warn").map((c) => c.id)).toEqual(
      expect.arrayContaining([
        "headers:/",
        "security.txt",
        "tls:leaf-key",
        "tls:leaf-lifetime",
        "tls:pq-group",
        "dns:dual-stack",
        "dns:dnssec",
        "dns:caa",
      ]),
    );
    const pinnacle = evaluateCompliance(currentObservation(), "pinnacle");
    expect(gateVerdict(pinnacle)).toBe("fail");
    expect(pinnacle.filter((c) => c.status === "fail").length).toBeGreaterThanOrEqual(8);
  });

  it("headers are judged on the 404 too, status code is no excuse", () => {
    const obs = pinnacleObservation();
    obs.responses = obs.responses.map((r) =>
      r.path === "/compliance-gate-nonexistent-path" ? { ...r, headers: {} } : r,
    );
    const checks = evaluateCompliance(obs, "current");
    const check = checks.find((c) => c.id === "headers:/compliance-gate-nonexistent-path")!;
    expect(check.status).toBe("fail");
    expect(check.detail).toContain("HTTP 404");
    expect(check.detail).toContain("missing Content-Security-Policy");
  });

  it("unobserved surfaces fail closed instead of passing silently", () => {
    const obs = pinnacleObservation();
    obs.responses = [];
    obs.tls = null;
    obs.dns = null;
    const checks = evaluateCompliance(obs, "current");
    expect(gateVerdict(checks)).toBe("fail");
    expect(checks.every((c) => c.status === "fail")).toBe(true);
  });

  it("rejects unsafe CSP and a Trusted Types default policy", () => {
    const obs = pinnacleObservation();
    obs.responses = obs.responses.map((r) =>
      r.path === "/"
        ? {
            ...r,
            headers: headers({
              "content-security-policy":
                "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'; object-src 'none'; base-uri 'self'; frame-ancestors *; require-trusted-types-for 'script'; trusted-types default",
            }),
          }
        : r,
    );
    const check = evaluateCompliance(obs, "current").find((c) => c.id === "headers:/")!;
    expect(check.status).toBe("fail");
    expect(check.detail).toContain("'unsafe-inline'");
    expect(check.detail).toContain("trusted-types policy list is not exactly [rout-worker]: default");
    expect(check.detail).toContain("frame-ancestors widened");
  });

  it("rejects an identity createHTML policy next to rout-worker", () => {
    const obs = pinnacleObservation();
    obs.responses = obs.responses.map((r) =>
      r.path === "/"
        ? {
            ...r,
            headers: headers({
              "content-security-policy": GOOD_CSP.replace(
                "trusted-types rout-worker",
                "trusted-types rout-svg rout-worker",
              ),
            }),
          }
        : r,
    );
    const check = evaluateCompliance(obs, "current").find((c) => c.id === "headers:/")!;
    expect(check.status).toBe("fail");
    expect(check.detail).toContain(
      "trusted-types policy list is not exactly [rout-worker]: rout-svg rout-worker",
    );
  });

  it("COEP report-only on /auth fails even the current profile", () => {
    const obs = currentObservation();
    const auth = obs.responses.find((r) => r.path === "/auth/login")!;
    auth.headers = headers({
      "cross-origin-embedder-policy": "",
      "cross-origin-embedder-policy-report-only": 'require-corp; report-to="coep"',
    });
    const check = evaluateCompliance(obs, "current").find((c) => c.id === "headers:/auth/login")!;
    expect(check.status).toBe("fail");
  });

  it("security.txt expiry, canonical and signature rules", () => {
    const at = "2026-12-13T00:00:00.000Z";
    expect(
      securityTxtProblems(
        "Contact: mailto:hallo@rout.be\nExpires: 2026-01-01T00:00:00.000Z\nCanonical: https://rout.be/.well-known/security.txt\n",
        "rout.be",
        at,
        "current",
      ).problems.join(),
    ).toContain("in the past");
    expect(
      securityTxtProblems(SECURITY_TXT, "example.com", at, "pinnacle").problems.join(),
    ).toContain("Canonical");
    expect(securityTxtProblems(undefined, "rout.be", at, "current").problems).toHaveLength(1);
  });

  /** rout.dlp.li after COEP enforcement: every surface 302s to sign-in. */
  function adminObservation(): ComplianceObservation {
    const obs = currentObservation();
    obs.host = "rout.dlp.li";
    obs.responses = REQUIRED_PATHS.map((p) => ({
      path: p,
      status: 302,
      headers: headers({
        location: "/auth/sign-in?redirect=%2Fadmin",
        "x-robots-tag": "noindex, nofollow, noarchive",
      }),
      body: "",
    }));
    obs.tls = { ...obs.tls!, subjectAltNames: ["rout.dlp.li"] };
    return obs;
  }

  it("admin fixture passes with 0 fails, TLS/DNS gaps warn as in current", () => {
    const checks = evaluateCompliance(adminObservation(), "admin");
    expect(checks.filter((c) => c.status === "fail")).toEqual([]);
    expect(gateVerdict(checks)).toBe("pass");
    expect(checks.map((c) => c.id)).toEqual(
      expect.arrayContaining([
        "admin:sign-in-redirect",
        "admin:no-health-leak",
        "admin:no-security-txt",
        "admin:no-public-metadata",
      ]),
    );
    expect(checks.map((c) => c.id)).not.toContain("status:404");
    expect(checks.filter((c) => c.status === "warn").map((c) => c.id)).toEqual(
      expect.arrayContaining(["tls:leaf-key", "dns:dual-stack", "dns:dnssec"]),
    );
    // The same shape is not a public host: current still fails it.
    expect(gateVerdict(evaluateCompliance(adminObservation(), "current"))).toBe("fail");
  });

  it("admin requires enforced COEP and full X-Robots-Tag on every response", () => {
    const reportOnly = adminObservation();
    reportOnly.responses = reportOnly.responses.map((r) =>
      r.path === "/"
        ? {
            ...r,
            headers: headers({
              location: "/auth/sign-in?redirect=%2Fadmin",
              "x-robots-tag": "noindex, nofollow, noarchive",
              "cross-origin-embedder-policy": "",
              "cross-origin-embedder-policy-report-only": 'require-corp; report-to="coep"',
            }),
          }
        : r,
    );
    const coepCheck = evaluateCompliance(reportOnly, "admin").find((c) => c.id === "headers:/")!;
    expect(coepCheck.status).toBe("fail");
    expect(coepCheck.detail).toContain("COEP report-only");

    const stacked = adminObservation();
    stacked.responses[0]!.headers["cross-origin-embedder-policy-report-only"] =
      'require-corp; report-to="coep"';
    expect(
      evaluateCompliance(stacked, "admin").find((c) => c.id === "headers:/")!.status,
    ).toBe("fail");

    for (const robots of ["", "noindex", "noindex, nofollow", "index, follow"]) {
      const obs = adminObservation();
      obs.responses = obs.responses.map((r) =>
        r.path === "/admin" || r.path === "/"
          ? { ...r, headers: { ...r.headers, "x-robots-tag": robots } }
          : r,
      );
      const check = evaluateCompliance(obs, "admin").find((c) => c.id === "headers:/")!;
      expect(check.status, robots).toBe("fail");
      expect(check.detail).toContain("X-Robots-Tag");
    }

    const weakCsp = adminObservation();
    weakCsp.responses[0]!.headers["content-security-policy"] =
      "default-src 'self'; script-src 'unsafe-inline'";
    expect(evaluateCompliance(weakCsp, "admin").find((c) => c.id === "headers:/")!.status).toBe(
      "fail",
    );
  });

  it("admin sign-in redirect is exact: status, host and path", () => {
    for (const [status, location] of [
      [200, "/auth/sign-in"],
      [404, "/auth/sign-in"],
      [302, "https://evil.example/auth/sign-in"],
      [302, "//evil.example/auth/sign-in"],
      [302, "http://rout.dlp.li/auth/sign-in"],
      [302, "/admin"],
      [302, "/auth/sign-in.evil"],
      [302, ""],
    ] as const) {
      const obs = adminObservation();
      obs.responses = obs.responses.map((r) =>
        r.path === "/" ? { ...r, status, headers: { ...r.headers, location } } : r,
      );
      const check = evaluateCompliance(obs, "admin").find(
        (c) => c.id === "admin:sign-in-redirect",
      )!;
      expect(check.status, `${status} ${location}`).toBe("fail");
    }
    const absolute = adminObservation();
    absolute.responses = absolute.responses.map((r) => ({
      ...r,
      headers: { ...r.headers, location: "https://rout.dlp.li/auth/sign-in?redirect=%2Fadmin" },
    }));
    expect(gateVerdict(evaluateCompliance(absolute, "admin"))).toBe("pass");
  });

  it("admin inversions fail on leaked health, security.txt and OIDC bodies", () => {
    const cases: [string, string, Partial<ObservedResponse>][] = [
      [
        "/api/health",
        "admin:no-health-leak",
        { status: 200, body: JSON.stringify({ status: "operational", latency_ms: 1, schema: "0329" }) },
      ],
      ["/api/health", "admin:no-health-leak", { body: '{"schema":"0329"}' }],
      [
        "/.well-known/security.txt",
        "admin:no-security-txt",
        { status: 200, body: "Contact: mailto:hallo@rout.be\nExpires: 2027-01-01T00:00:00Z\n" },
      ],
      [
        "/.well-known/openid-configuration",
        "admin:no-public-metadata",
        { status: 200, body: JSON.stringify({ issuer: "https://rout.dlp.li" }) },
      ],
      ["/.well-known/openid-configuration", "admin:no-public-metadata", { body: undefined }],
    ];
    for (const [path, id, patch] of cases) {
      const obs = adminObservation();
      obs.responses = obs.responses.map((r) => (r.path === path ? { ...r, ...patch } : r));
      const check = evaluateCompliance(obs, "admin").find((c) => c.id === id)!;
      expect(check.status, `${path} ${JSON.stringify(patch)}`).toBe("fail");
    }
  });

  it("admin unobserved surfaces fail closed", () => {
    const obs = adminObservation();
    obs.responses = [];
    obs.tls = null;
    obs.dns = null;
    const checks = evaluateCompliance(obs, "admin");
    expect(gateVerdict(checks)).toBe("fail");
    expect(checks.every((c) => c.status === "fail")).toBe(true);
  });

  it("health schema is exact: no extra fields, 4-digit schema level", () => {
    expect(
      healthProblems(JSON.stringify({ status: "operational", latency_ms: 1, schema: "0320" })),
    ).toEqual([]);
    expect(
      healthProblems(
        JSON.stringify({ status: "ok", latency_ms: -1, schema: "320", version: "1.0" }),
      ),
    ).toHaveLength(4);
    expect(healthProblems("not json")).toEqual(["health body is not JSON"]);
  });
});
