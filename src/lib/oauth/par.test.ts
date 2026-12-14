import { describe, expect, it } from "vitest";
import {
  openPushedParams, sealPushedParams, validatePushedParams, validateSignedPushedForm,
  PAR_TTL_SECONDS, type PushedParams,
} from "./par";

const SECRET = "test-secret-that-is-at-least-32-chars-long";
const PARAMS: PushedParams = {
  clientId: "client-1", redirectUri: "https://app.example.com/cb", scope: "openid profile",
  state: "s1", nonce: "n1", codeChallenge: "a".repeat(43), codeChallengeMethod: "S256",
  prompt: null, maxAge: null, acrValues: null, loginHint: null, resource: null, dpopJkt: null,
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
  it("refuses nested request/request_uri; dpop_jkt only as a real thumbprint (G6)", () => {
    expect(validatePushedParams(form({ request_uri: "urn:x" })).ok).toBe(false);
    expect(validatePushedParams(form({ request: "a.b.c" })).ok).toBe(false);
    expect(validatePushedParams(form({ dpop_jkt: "abc" })).ok).toBe(false);
    expect(validatePushedParams(form({ dpop_jkt: "a".repeat(44) })).ok).toBe(false);
    const bound = validatePushedParams(form({ dpop_jkt: "a".repeat(43) }));
    expect(bound.ok).toBe(true);
    if (bound.ok) expect(bound.params.dpopJkt).toBe("a".repeat(43));
    const unbound = validatePushedParams(form());
    expect(unbound.ok).toBe(true);
    if (unbound.ok) expect(unbound.params.dpopJkt).toBeNull();
  });
  it("response_type must be exactly code in a push (G7)", () => {
    for (const rt of ["token", "id_token", "code token", "code id_token", "none", ""]) {
      expect(validatePushedParams(form({ response_type: rt })).ok, rt).toBe(false);
    }
    const missing = form(); missing.delete("response_type");
    expect(validatePushedParams(missing).ok).toBe(false);
  });
  it("signed PAR form carries only client_id, request and client auth", () => {
    const signed = new URLSearchParams({
      client_id: "client-1", request: "a.b.c",
      client_assertion: "x.y.z",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    });
    expect(validateSignedPushedForm(signed)).toMatchObject({ ok: true, clientId: "client-1" });
    // A plain parameter next to the signed object is a merge/downgrade
    // attempt: refused, never silently ignored or preferred.
    for (const extra of ["redirect_uri", "scope", "code_challenge", "request_uri", "dpop_jkt", "response_type"]) {
      const f = new URLSearchParams(signed);
      f.set(extra, "x");
      expect(validateSignedPushedForm(f).ok, extra).toBe(false);
    }
    const dup = new URLSearchParams(signed);
    dup.append("request", "d.e.f");
    expect(validateSignedPushedForm(dup).ok).toBe(false);
    const noClient = new URLSearchParams({ request: "a.b.c" });
    expect(validateSignedPushedForm(noClient).ok).toBe(false);
    expect(validateSignedPushedForm(form()).ok).toBe(false);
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
  it("seals the signed-carrier flag inside the payload", async () => {
    const uri = await sealPushedParams({ ...PARAMS, signedRequestObject: true }, SECRET, 1000);
    const opened = await openPushedParams(uri, "client-1", SECRET, 1000);
    expect(opened?.signedRequestObject).toBe(true);
    const unsigned = await sealPushedParams(PARAMS, SECRET, 1000);
    expect((await openPushedParams(unsigned, "client-1", SECRET, 1000))?.signedRequestObject)
      .toBeUndefined();
  });
  it("expires and rejects tampering", async () => {
    const uri = await sealPushedParams(PARAMS, SECRET, 1000);
    expect(await openPushedParams(uri, "client-1", SECRET, 1000 + PAR_TTL_SECONDS)).toBeNull();
    const tampered = uri.slice(0, -2) + (uri.endsWith("AA") ? "BB" : "AA");
    expect(await openPushedParams(tampered, "client-1", SECRET, 1000)).toBeNull();
    expect(await openPushedParams("urn:ietf:params:oauth:request_uri:garbage", "client-1", SECRET, 1000)).toBeNull();
  });
});
