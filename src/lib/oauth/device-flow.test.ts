import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64uEncode } from "@/lib/support/hybrid-signature";
import { jsonB64u } from "@/lib/eudi/jose";
import {
  normalizeUserCode,
  userCodeFromRandom,
  validateClientJwks,
  verifyClientAssertion,
  type ClientJwk,
} from "./device-flow";
import { parseCimdDocument } from "./agent-lane";
import { allowedStepUpMethods, isSingleUseStepUpAction, methodAcceptedFor, newStepUpJti, proofCoversAction } from "@/lib/auth/step-up-rules";

const enc = new TextEncoder();

function edKeypair(kid = "key-1"): { jwk: ClientJwk; sign: (input: string) => string } {
  const secret = ed25519.utils.randomSecretKey();
  const jwk: ClientJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: b64uEncode(ed25519.getPublicKey(secret)),
    kid,
  };
  return {
    jwk,
    sign: (input) => b64uEncode(ed25519.sign(enc.encode(input), secret)),
  };
}

function assertion(
  key: ReturnType<typeof edKeypair>,
  payload: Record<string, unknown>,
  header: Record<string, unknown> = {},
): string {
  const h = jsonB64u({ alg: "EdDSA", typ: "JWT", kid: "key-1", ...header });
  const p = jsonB64u(payload);
  return `${h}.${p}.${key.sign(`${h}.${p}`)}`;
}

const NOW = 1_800_000_000;
const basePayload = {
  iss: "https://agent.example/client.json",
  sub: "https://agent.example/client.json",
  aud: "https://rout.be",
  iat: NOW - 10,
  exp: NOW + 120,
  jti: "assertion-jti-1",
};
const verify = (a: string, jwks: { keys: ClientJwk[] } | null) =>
  verifyClientAssertion({
    assertion: a,
    clientId: "https://agent.example/client.json",
    issuer: "https://rout.be",
    tokenEndpoint: "https://rout.be/api/public/oauth/token",
    jwks,
    nowSeconds: NOW,
  });

describe("device user codes", () => {
  it("are 8 consonants in XXXX-XXXX, unbiased and normalisable", () => {
    const code = userCodeFromRandom(new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8]));
    expect(code).toMatch(/^[BCDFGHJKMNPQRSTVWXZ]{4}-[BCDFGHJKMNPQRSTVWXZ]{4}$/);
    expect(normalizeUserCode(code.toLowerCase().replace("-", " "))).toBe(code);
    expect(normalizeUserCode("AEIO-U123")).toBeNull();
    expect(normalizeUserCode("BCDF-GHJ")).toBeNull();
    expect(() => userCodeFromRandom(new Uint8Array([255, 254]))).toThrow();
  });
});

describe("private_key_jwt client assertions (RFC 7523)", () => {
  it("accepts a registered-key assertion for issuer or token endpoint", () => {
    const key = edKeypair();
    expect(verify(assertion(key, basePayload), { keys: [key.jwk] })).toMatchObject({
      ok: true,
      jti: "assertion-jti-1",
    });
    expect(
      verify(assertion(key, { ...basePayload, aud: "https://rout.be/api/public/oauth/token" }), {
        keys: [key.jwk],
      }).ok,
    ).toBe(true);
  });

  it("refuses wrong key, wrong iss/sub/aud, stale or over-long exp, missing jti", () => {
    const key = edKeypair();
    const other = edKeypair();
    const jwks = { keys: [key.jwk] };
    expect(verify(assertion(other, basePayload), jwks).ok).toBe(false);
    expect(verify(assertion(key, { ...basePayload, sub: "someone-else" }), jwks).ok).toBe(false);
    expect(verify(assertion(key, { ...basePayload, aud: "https://evil.example" }), jwks).ok).toBe(
      false,
    );
    expect(verify(assertion(key, { ...basePayload, exp: NOW - 1 }), jwks).ok).toBe(false);
    expect(verify(assertion(key, { ...basePayload, exp: NOW + 3600 }), jwks).ok).toBe(false);
    expect(verify(assertion(key, { ...basePayload, iat: NOW + 3600 }), jwks).ok).toBe(false);
    const { jti: _jti, ...noJti } = basePayload;
    expect(verify(assertion(key, noJti), jwks).ok).toBe(false);
    expect(verify(assertion(key, basePayload), null).ok).toBe(false);
  });

  it("refuses embedded key material and non-ES256/EdDSA algorithms", () => {
    const key = edKeypair();
    const jwks = { keys: [key.jwk] };
    expect(verify(assertion(key, basePayload, { jwk: key.jwk }), jwks).ok).toBe(false);
    expect(verify(assertion(key, basePayload, { alg: "none" }), jwks).ok).toBe(false);
    expect(verify(assertion(key, basePayload, { kid: "unknown" }), jwks).ok).toBe(false);
  });

  it("strictAudience (FAPI) accepts only the exact issuer string", () => {
    const key = edKeypair();
    const jwks = { keys: [key.jwk] };
    const strict = (a: string) =>
      verifyClientAssertion({
        assertion: a,
        clientId: "https://agent.example/client.json",
        issuer: "https://rout.be",
        tokenEndpoint: "https://rout.be/api/public/oauth/token",
        jwks,
        nowSeconds: NOW,
        strictAudience: true,
      });
    expect(strict(assertion(key, basePayload)).ok).toBe(true);
    // Token-endpoint aud and array aud stay valid for standard clients
    // (previous test) but are downgrades for a FAPI client.
    expect(strict(assertion(key, { ...basePayload, aud: "https://rout.be/api/public/oauth/token" })).ok).toBe(false);
    expect(strict(assertion(key, { ...basePayload, aud: ["https://rout.be"] })).ok).toBe(false);
    expect(strict(assertion(key, basePayload, { crit: ["exp"] })).ok).toBe(false);
  });

  it("jwks validation refuses private members and duplicate kids", () => {
    const key = edKeypair();
    expect(validateClientJwks({ keys: [key.jwk] }).ok).toBe(true);
    expect(validateClientJwks({ keys: [{ ...key.jwk, d: "secret" }] }).ok).toBe(false);
    expect(validateClientJwks({ keys: [key.jwk, key.jwk] }).ok).toBe(false);
    expect(validateClientJwks({ keys: [] }).ok).toBe(false);
  });

  it("CIMD documents may register private_key_jwt + device grant, nothing broader", () => {
    const key = edKeypair();
    const url = "https://agent.example/client.json";
    const doc = {
      client_id: url,
      client_name: "Example Agent",
      redirect_uris: ["https://agent.example/cb"],
      scope: "openid assets:write",
      grant_types: ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"],
      token_endpoint_auth_method: "private_key_jwt",
      jwks: { keys: [key.jwk] },
    };
    const ok = parseCimdDocument(doc, url);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.client.tokenEndpointAuthMethod).toBe("private_key_jwt");
      expect(ok.client.jwks?.keys).toHaveLength(1);
    }
    expect(parseCimdDocument({ ...doc, jwks: undefined }, url).ok).toBe(false);
    expect(
      parseCimdDocument({ ...doc, token_endpoint_auth_method: "client_secret_post" }, url).ok,
    ).toBe(false);
    expect(parseCimdDocument({ ...doc, token_endpoint_auth_method: "none" }, url).ok).toBe(false); // jwks without private_key_jwt
  });
});

describe("device approval step-up", () => {
  it("is passkey-only and single-use; no other factor can approve", () => {
    const all = { passkey: true, totp: true, sms: true, backup: true, password: true, card: true };
    expect(allowedStepUpMethods(all, "oauth_device_approve")).toEqual(["passkey"]);
    expect(allowedStepUpMethods({ passkey: false, totp: true }, "oauth_device_approve")).toEqual([]);
    for (const m of ["totp", "email", "sms", "backup", "password", "card"] as const)
      expect(methodAcceptedFor("oauth_device_approve", m)).toBe(false);
    expect(isSingleUseStepUpAction("oauth_device_approve")).toBe(true);
    // A general UV passkey proof covers it once; a scoped TOTP proof never does.
    expect(proofCoversAction({ method: "passkey", verifiedAtSec: 0, scope: "*", jti: newStepUpJti() }, "oauth_device_approve")).toBe(true);
    expect(proofCoversAction({ method: "totp", verifiedAtSec: 0, scope: "oauth_device_approve", jti: newStepUpJti() }, "oauth_device_approve")).toBe(false);
  });
});
