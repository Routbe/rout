import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64uEncode } from "@/lib/support/hybrid-signature";
import { jsonB64u } from "@/lib/eudi/jose";
import { verifyRequestObject } from "./jar";
import type { ClientJwk } from "./device-flow";

const enc = new TextEncoder();
const NOW = 1_800_000_000;
function keypair() {
  const secret = ed25519.utils.randomSecretKey();
  const jwk: ClientJwk = { kty: "OKP", crv: "Ed25519", x: b64uEncode(ed25519.getPublicKey(secret)), kid: "k1" };
  return { jwk, sign: (i: string) => b64uEncode(ed25519.sign(enc.encode(i), secret)) };
}
const claims = {
  iss: "client-1", aud: "https://rout.be", iat: NOW - 5, exp: NOW + 120, jti: "jar-jti-0001",
  response_type: "code", client_id: "client-1", redirect_uri: "https://app.example.com/cb",
  scope: "openid profile", state: "s1", nonce: "n1",
  code_challenge: "a".repeat(43), code_challenge_method: "S256", max_age: 300,
};
function requestObject(key: ReturnType<typeof keypair>, payload: Record<string, unknown>, header: Record<string, unknown> = {}) {
  const h = jsonB64u({ alg: "EdDSA", typ: "oauth-authz-req+jwt", kid: "k1", ...header });
  const p = jsonB64u(payload);
  return `${h}.${p}.${key.sign(`${h}.${p}`)}`;
}
const verify = (jwt: string, jwks: { keys: ClientJwk[] } | null) =>
  verifyRequestObject({ requestObject: jwt, clientId: "client-1", issuer: "https://rout.be", jwks, nowSeconds: NOW });

describe("JAR request object (RFC 9101)", () => {
  it("accepts a correctly signed request object", () => {
    const key = keypair();
    const d = verify(requestObject(key, claims), { keys: [key.jwk] });
    expect(d.ok).toBe(true);
    if (d.ok) {
      expect(d.params.redirectUri).toBe("https://app.example.com/cb");
      expect(d.params.maxAge).toBe("300");
      expect(d.params.jti).toBe("jar-jti-0001");
      expect(d.params.exp).toBe(NOW + 120);
    }
  });
  it("rejects wrong typ, aud, iss, expiry and embedded keys", () => {
    const key = keypair();
    const jwks = { keys: [key.jwk] };
    expect(verify(requestObject(key, claims, { typ: "JWT" }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, aud: ["https://rout.be"] }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, iss: "client-2" }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, exp: NOW - 1 }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, claims, { jwk: key.jwk }), jwks).ok).toBe(false);
    expect(verify(requestObject(keypair(), claims), jwks).ok).toBe(false);
    expect(verify(requestObject(key, claims), null).ok).toBe(false);
  });
  it("requires code flow, redirect_uri and PKCE S256 inside the object", () => {
    const key = keypair();
    const jwks = { keys: [key.jwk] };
    expect(verify(requestObject(key, { ...claims, response_type: "id_token" }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, response_type: "code token" }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, response_type: "token" }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, code_challenge_method: "plain" }), jwks).ok).toBe(false);
    const { redirect_uri: _r, ...noRedirect } = claims;
    expect(verify(requestObject(key, noRedirect), jwks).ok).toBe(false);
  });
});

describe("JAR dpop_jkt code binding (G6)", () => {
  it("carries a well-formed thumbprint, refuses malformed claims", () => {
    const key = keypair();
    const jwks = { keys: [key.jwk] };
    const bound = verify(requestObject(key, { ...claims, dpop_jkt: "a".repeat(43) }), jwks);
    expect(bound.ok).toBe(true);
    if (bound.ok) expect(bound.params.dpopJkt).toBe("a".repeat(43));
    const unbound = verify(requestObject(key, claims), jwks);
    expect(unbound.ok).toBe(true);
    if (unbound.ok) expect(unbound.params.dpopJkt).toBeNull();
    for (const bad of ["abc", "a".repeat(44), 42, ["a".repeat(43)]]) {
      expect(verify(requestObject(key, { ...claims, dpop_jkt: bad }), jwks).ok, String(bad)).toBe(false);
    }
  });
});

describe("JAR alg allowlist + replay identity", () => {
  it("refuses none/HS256/RS256/ES384 and crit, even correctly signed", () => {
    const key = keypair();
    const jwks = { keys: [key.jwk] };
    for (const alg of ["none", "HS256", "RS256", "ES384", "Ed25519"]) {
      expect(verify(requestObject(key, claims, { alg }), jwks).ok, alg).toBe(false);
    }
    expect(verify(requestObject(key, claims, { crit: ["exp"] }), jwks).ok).toBe(false);
    // Key-type confusion: an EC-registered key never verifies EdDSA.
    const ecJwk = { kty: "EC", crv: "P-256", x: key.jwk.x, y: key.jwk.x, kid: "k1" } as unknown as ClientJwk;
    expect(verify(requestObject(key, claims), { keys: [ecJwk] }).ok).toBe(false);
  });
  it("requires jti (8-128) and iat within a <=10 minute lifetime", () => {
    const key = keypair();
    const jwks = { keys: [key.jwk] };
    const { jti: _j, ...noJti } = claims;
    const { iat: _i, ...noIat } = claims;
    expect(verify(requestObject(key, noJti), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, jti: "short" }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, jti: 42 }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, noIat), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, iat: NOW + 3600, exp: NOW + 3700 }), jwks).ok).toBe(false);
    expect(verify(requestObject(key, { ...claims, iat: NOW - 900, exp: NOW + 60 }), jwks).ok).toBe(false);
  });
});
