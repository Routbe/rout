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
  "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; require-trusted-types-for 'script'; trusted-types rout-svg rout-style rout-code rout-preview; report-to csp";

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
    expect(check.detail).toContain("default policy");
    expect(check.detail).toContain("frame-ancestors widened");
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
