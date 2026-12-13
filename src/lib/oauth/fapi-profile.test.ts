import { describe, expect, it } from "vitest";
import {
  fapiAuthorizeDecision,
  fapiGrantDecision,
  fapiParDecision,
  fapiRegistrationDecision,
  fapiTokenDecision,
  isFapi2Client,
  type AuthorizeCarrier,
  type FapiClientShape,
} from "./fapi-profile";

const FAPI: FapiClientShape = {
  securityProfile: "fapi2",
  tokenEndpointAuthMethod: "private_key_jwt",
  jwks: { keys: [{ kty: "OKP" }] },
  requirePkce: true,
  hasSecret: false,
};
const STANDARD: FapiClientShape = {
  securityProfile: "standard",
  tokenEndpointAuthMethod: "client_secret_post",
  jwks: null,
  requirePkce: false,
  hasSecret: true,
};
const CHALLENGE = "a".repeat(43);
const authorize = (client: FapiClientShape, carrier: AuthorizeCarrier, over = {}) =>
  fapiAuthorizeDecision({
    client,
    carrier,
    codeChallenge: CHALLENGE,
    codeChallengeMethod: "S256",
    ...over,
  });

describe("per-client FAPI 2.0 profile (downgrade gate)", () => {
  it("only the exact fapi2 profile value activates enforcement", () => {
    expect(isFapi2Client(FAPI)).toBe(true);
    for (const v of ["standard", "FAPI2", "fapi", "", null, undefined])
      expect(isFapi2Client({ securityProfile: v }), String(v)).toBe(false);
  });

  it("refuses every downgrade carrier for a FAPI client, accepts PAR+JAR", () => {
    // The Tamarin counterexample: plain authorize with copied
    // challenge/nonce/state. Unsigned PAR and browser-carried JAR are
    // the same downgrade one layer down; all three must fail closed.
    for (const carrier of ["plain", "par", "jar"] as const) {
      const d = authorize(FAPI, carrier);
      expect(d.ok, carrier).toBe(false);
      if (!d.ok) expect(d.error).toBe("invalid_request");
    }
    expect(authorize(FAPI, "par-jar").ok).toBe(true);
  });

  it("leaves non-FAPI clients unchanged on every carrier", () => {
    for (const carrier of ["plain", "par", "jar", "par-jar"] as const)
      expect(authorize(STANDARD, carrier).ok, carrier).toBe(true);
    // Even without PKCE: a confidential standard client may opt out.
    expect(authorize(STANDARD, "plain", { codeChallenge: "", codeChallengeMethod: "" }).ok).toBe(
      true,
    );
  });

  it("requires PKCE S256 for FAPI even on the right carrier", () => {
    for (const over of [
      { codeChallenge: "", codeChallengeMethod: "" },
      { codeChallenge: CHALLENGE, codeChallengeMethod: "plain" },
      { codeChallenge: "short", codeChallengeMethod: "S256" },
      { codeChallenge: "a".repeat(129), codeChallengeMethod: "S256" },
    ])
      expect(authorize(FAPI, "par-jar", over).ok).toBe(false);
  });

  it("fails closed on an inconsistent FAPI registration", () => {
    const broken: FapiClientShape[] = [
      { ...FAPI, tokenEndpointAuthMethod: "client_secret_post" },
      { ...FAPI, tokenEndpointAuthMethod: "none" },
      { ...FAPI, jwks: null },
      { ...FAPI, jwks: { keys: [] } },
      { ...FAPI, requirePkce: false },
      { ...FAPI, hasSecret: true },
    ];
    for (const client of broken) {
      expect(fapiRegistrationDecision(client).ok).toBe(false);
      expect(authorize(client, "par-jar").ok).toBe(false);
      expect(fapiParDecision({ client, signedRequestObject: true }).ok).toBe(false);
      expect(fapiTokenDecision({ client, dpopJkt: "jkt" }).ok).toBe(false);
    }
    expect(fapiRegistrationDecision(STANDARD).ok).toBe(true);
  });

  it("requires a signed request object inside the PAR push", () => {
    expect(fapiParDecision({ client: FAPI, signedRequestObject: false }).ok).toBe(false);
    expect(fapiParDecision({ client: FAPI, signedRequestObject: true }).ok).toBe(true);
    expect(fapiParDecision({ client: STANDARD, signedRequestObject: false }).ok).toBe(true);
  });

  it("never mints a Bearer token for a FAPI client", () => {
    for (const dpopJkt of [null, undefined, ""]) {
      const d = fapiTokenDecision({ client: FAPI, dpopJkt });
      expect(d.ok).toBe(false);
      if (!d.ok) expect(d.error).toBe("invalid_dpop_proof");
    }
    expect(fapiTokenDecision({ client: FAPI, dpopJkt: "thumbprint" }).ok).toBe(true);
    expect(fapiTokenDecision({ client: STANDARD, dpopJkt: null }).ok).toBe(true);
  });

  it("refuses non-FAPI grants for FAPI clients only", () => {
    for (const grant of ["device_code", "client_credentials"] as const) {
      const d = fapiGrantDecision({ client: FAPI, grant });
      expect(d.ok, grant).toBe(false);
      if (!d.ok) expect(d.error).toBe("unauthorized_client");
      expect(fapiGrantDecision({ client: STANDARD, grant }).ok).toBe(true);
    }
    for (const grant of ["authorization_code", "refresh_token"] as const)
      expect(fapiGrantDecision({ client: FAPI, grant }).ok).toBe(true);
  });
});
