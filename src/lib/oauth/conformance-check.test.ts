import { describe, expect, it } from "vitest";
import { evaluateDiscovery, summarizeFindings } from "./conformance-check";

const BASE = {
  issuer: "https://rout.be",
  authorization_endpoint: "https://rout.be/oauth/authorize",
  token_endpoint: "https://rout.be/api/public/oauth/token",
  jwks_uri: "https://rout.be/.well-known/jwks.json",
  userinfo_endpoint: "https://rout.be/api/public/oauth/userinfo",
  response_types_supported: ["code"],
  code_challenge_methods_supported: ["S256"],
  authorization_response_iss_parameter_supported: true,
  token_endpoint_auth_methods_supported: ["private_key_jwt"],
  dpop_signing_alg_values_supported: ["ES256"],
  id_token_signing_alg_values_supported: ["ES256"],
  response_modes_supported: ["query"],
};

describe("conformance discovery evaluation", () => {
  it("flags missing PAR/JAR/JARM as gaps, not failures", () => {
    const findings = evaluateDiscovery(BASE);
    const byCheck = Object.fromEntries(findings.map((f) => [f.check, f.level]));
    expect(byCheck["PAR endpoint (RFC 9126)"]).toBe("gap");
    expect(byCheck["JAR request parameter (RFC 9101)"]).toBe("gap");
    expect(byCheck["JARM response_mode=jwt"]).toBe("gap");
    expect(summarizeFindings(findings).fail).toBe(0);
  });
  it("passes fully when PAR/JAR/JARM are advertised", () => {
    const findings = evaluateDiscovery({
      ...BASE,
      pushed_authorization_request_endpoint: "https://rout.be/api/public/oauth/par",
      require_pushed_authorization_requests: true,
      request_parameter_supported: true,
      response_modes_supported: ["query", "jwt", "query.jwt"],
    });
    expect(summarizeFindings(findings)).toEqual({ pass: findings.length, gap: 0, fail: 0 });
  });
  it("fails on implicit response types and missing iss support", () => {
    const findings = evaluateDiscovery({
      ...BASE, response_types_supported: ["code", "id_token"],
      authorization_response_iss_parameter_supported: false,
    });
    expect(summarizeFindings(findings).fail).toBe(2);
  });
});
