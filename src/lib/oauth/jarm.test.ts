import { describe, expect, it } from "vitest";
import { buildJarmClaims, isJarmMode, isSupportedResponseMode, JARM_TTL_SECONDS } from "./jarm";

describe("JARM (signed authorization responses)", () => {
  it("recognizes jwt modes and rejects unknown modes", () => {
    expect(isJarmMode("jwt")).toBe(true);
    expect(isJarmMode("query.jwt")).toBe(true);
    expect(isJarmMode("query")).toBe(false);
    expect(isSupportedResponseMode(null)).toBe(true);
    expect(isSupportedResponseMode("fragment")).toBe(false);
    expect(isSupportedResponseMode("form_post.jwt")).toBe(false);
  });
  it("claims carry iss/aud/exp, code and state, without duplicating iss/state params", () => {
    const claims = buildJarmClaims({
      issuer: "https://rout.be", clientId: "client-1",
      params: { code: "abc", iss: "https://evil.example", state: "spoof" },
      state: "s1", nowSeconds: 1000,
    });
    expect(claims).toMatchObject({
      iss: "https://rout.be", aud: "client-1", code: "abc", state: "s1",
      iat: 1000, exp: 1000 + JARM_TTL_SECONDS,
    });
  });
  it("error responses are signed the same way, state omitted when absent", () => {
    const claims = buildJarmClaims({
      issuer: "https://rout.be", clientId: "client-1",
      params: { error: "access_denied", error_description: "Geen toestemming." },
      state: null, nowSeconds: 1000,
    });
    expect(claims["error"]).toBe("access_denied");
    expect("state" in claims).toBe(false);
  });
});
