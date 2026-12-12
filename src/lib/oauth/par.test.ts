import { describe, expect, it } from "vitest";
import {
  openPushedParams, sealPushedParams, validatePushedParams, PAR_TTL_SECONDS, type PushedParams,
} from "./par";

const SECRET = "test-secret-that-is-at-least-32-chars-long";
const PARAMS: PushedParams = {
  clientId: "client-1", redirectUri: "https://app.example.com/cb", scope: "openid profile",
  state: "s1", nonce: "n1", codeChallenge: "a".repeat(43), codeChallengeMethod: "S256",
  prompt: null, maxAge: null, acrValues: null, loginHint: null, resource: null,
};
const form = (over: Record<string, string> = {}) => new URLSearchParams({
  client_id: "client-1", response_type: "code", redirect_uri: "https://app.example.com/cb",
  code_challenge: "a".repeat(43), code_challenge_method: "S256", scope: "openid", ...over,
});

describe("PAR parameter validation (RFC 9126 / FAPI 2.0)", () => {
  it("accepts a well-formed pushed request", () => {
    const v = validatePushedParams(form());
    expect(v.ok).toBe(true);
  });
  it("requires response_type=code, redirect_uri and PKCE S256", () => {
    expect(validatePushedParams(form({ response_type: "id_token" })).ok).toBe(false);
    const noRedirect = form(); noRedirect.delete("redirect_uri");
    expect(validatePushedParams(noRedirect).ok).toBe(false);
    expect(validatePushedParams(form({ code_challenge_method: "plain" })).ok).toBe(false);
    const noPkce = form(); noPkce.delete("code_challenge");
    expect(validatePushedParams(noPkce).ok).toBe(false);
  });
  it("refuses nested request/request_uri and unimplemented dpop_jkt", () => {
    expect(validatePushedParams(form({ request_uri: "urn:x" })).ok).toBe(false);
    expect(validatePushedParams(form({ dpop_jkt: "abc" })).ok).toBe(false);
  });
});

describe("sealed request_uri", () => {
  it("round-trips and binds to the client", async () => {
    const uri = await sealPushedParams(PARAMS, SECRET, 1000);
    expect(uri.startsWith("urn:ietf:params:oauth:request_uri:")).toBe(true);
    const opened = await openPushedParams(uri, "client-1", SECRET, 1000 + PAR_TTL_SECONDS - 1);
    expect(opened?.redirectUri).toBe(PARAMS.redirectUri);
    expect(opened?.jti).toBeTruthy();
    expect(await openPushedParams(uri, "client-2", SECRET, 1000)).toBeNull();
  });
  it("expires and rejects tampering", async () => {
    const uri = await sealPushedParams(PARAMS, SECRET, 1000);
    expect(await openPushedParams(uri, "client-1", SECRET, 1000 + PAR_TTL_SECONDS)).toBeNull();
    const tampered = uri.slice(0, -2) + (uri.endsWith("AA") ? "BB" : "AA");
    expect(await openPushedParams(tampered, "client-1", SECRET, 1000)).toBeNull();
    expect(await openPushedParams("urn:ietf:params:oauth:request_uri:garbage", "client-1", SECRET, 1000)).toBeNull();
  });
});
