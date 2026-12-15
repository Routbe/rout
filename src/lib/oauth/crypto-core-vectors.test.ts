import { describe, expect, it } from "vitest";
import { parseMaxAge, parseOidcPrompt, validAccessClaims } from "./token-policy";
import { fapiAuthorizeDecision, fapiTokenDecision } from "./fapi-profile";

/**
 * Shared vectors with crates/rout-crypto-core (Rust mirror of the pure
 * policy in token-policy.ts / fapi-profile.ts). The same inputs and
 * outcomes are asserted in the crate's unit tests and differential
 * fuzz targets; if a vector changes here, change it there too — the
 * Rust core must never silently diverge from the live TS policy.
 * The crate is not wired into the request path yet (validation mirror
 * only), so this test pins semantics, not runtime behaviour.
 */
describe("rout-crypto-core shared policy vectors", () => {
  const claims = {
    iss: "https://rout.be",
    token_use: "access",
    sub: "pairwise-1",
    aud: ["app"],
    scope: "openid",
    exp: 2_000,
    iat: 1_000,
  };

  it("token policy vectors match the Rust mirror", () => {
    expect(validAccessClaims(claims, "https://rout.be", 1_500)).toBe(true);
    expect(validAccessClaims({ ...claims, exp: 1_500 }, "https://rout.be", 1_500)).toBe(false);
    expect(validAccessClaims({ ...claims, iat: 1_501 }, "https://rout.be", 1_500)).toBe(false);
    expect(validAccessClaims({ ...claims, aud: [""] }, "https://rout.be", 1_500)).toBe(false);
    expect(validAccessClaims(claims, "https://evil.example", 1_500)).toBe(false);
  });

  it("prompt and max_age vectors match the Rust mirror", () => {
    expect(parseOidcPrompt(null)).toEqual([]);
    expect(parseOidcPrompt("none")).toEqual(["none"]);
    expect(() => parseOidcPrompt("none login")).toThrow();
    expect(() => parseOidcPrompt("login login")).toThrow();
    expect(() => parseOidcPrompt("bogus")).toThrow();
    expect(parseMaxAge(null)).toBeNull();
    expect(parseMaxAge("300")).toBe(300);
    expect(() => parseMaxAge("-1")).toThrow();
    expect(() => parseMaxAge("9007199254740992")).toThrow();
  });

  it("FAPI downgrade vectors match the Rust mirror", () => {
    const client = {
      securityProfile: "fapi2",
      tokenEndpointAuthMethod: "private_key_jwt",
      jwks: { keys: [{}] },
      requirePkce: true,
      hasSecret: false,
    };
    const challenge = "a".repeat(43);
    for (const carrier of ["plain", "par", "jar"] as const) {
      expect(
        fapiAuthorizeDecision({ client, carrier, codeChallenge: challenge, codeChallengeMethod: "S256" }).ok,
      ).toBe(false);
    }
    expect(
      fapiAuthorizeDecision({ client, carrier: "par-jar", codeChallenge: challenge, codeChallengeMethod: "S256" }).ok,
    ).toBe(true);
    expect(
      fapiAuthorizeDecision({ client, carrier: "par-jar", codeChallenge: challenge, codeChallengeMethod: "plain" }).ok,
    ).toBe(false);
    expect(fapiTokenDecision({ client, dpopJkt: null })).toMatchObject({
      ok: false,
      error: "invalid_dpop_proof",
    });
    expect(fapiTokenDecision({ client, dpopJkt: "thumbprint" }).ok).toBe(true);
  });
});
