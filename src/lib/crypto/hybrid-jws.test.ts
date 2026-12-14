import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64uEncode } from "@/lib/support/hybrid-signature";
import {
  hybridJwks,
  hybridTokenPublicKey,
  signHybridJws,
  verifyHybridJws,
  verifyLegacyEd25519Jws,
  type HybridTokenSigningKey,
} from "./hybrid-jws";

// TEST ONLY keys: fixed seeds, never production material.
const seed = (n: number) => new Uint8Array(32).fill(n);
const KEY: HybridTokenSigningKey = {
  kid: "hybrid-test-1",
  ed25519Seed: seed(7),
  mldsa65Seed: seed(9),
};
const OTHER: HybridTokenSigningKey = {
  kid: "hybrid-test-1",
  ed25519Seed: seed(11),
  mldsa65Seed: seed(13),
};
const PUB = hybridTokenPublicKey(KEY);
const NOW = 1_800_000_000;
const claims = {
  iss: "https://rout.be",
  aud: "rout-api",
  sub: "member-1",
  iat: NOW - 10,
  exp: NOW + 600,
};
const opts = { issuer: "https://rout.be", audience: "rout-api", nowSeconds: NOW };

describe("hybrid JWS (Ed25519 + ML-DSA-65, both required)", () => {
  it("round-trips and publishes OKP + AKP JWKs under one kid", () => {
    const token = signHybridJws(claims, KEY);
    expect(token.signatures).toHaveLength(2);
    expect(verifyHybridJws(JSON.stringify(token), [PUB], opts).claims).toEqual(claims);
    expect(verifyHybridJws(token, [PUB], opts).kid).toBe(KEY.kid);
    const jwks = hybridJwks([PUB]);
    expect(jwks.keys.map((k) => `${k["kty"]}/${k["alg"]}`)).toEqual(["OKP/EdDSA", "AKP/ML-DSA-65"]);
    expect(jwks.keys[1]!["pub"]).toHaveLength(2603); // 1952 bytes base64url
  });

  it("rejects downgrade: one leg removed, duplicated, or swapped for another key", () => {
    const token = signHybridJws(claims, KEY);
    expect(() =>
      verifyHybridJws({ ...token, signatures: [token.signatures[0]!] }, [PUB], opts),
    ).toThrow(/exactly two/);
    expect(() =>
      verifyHybridJws(
        { ...token, signatures: [token.signatures[0]!, token.signatures[0]!] },
        [PUB],
        opts,
      ),
    ).toThrow(/duplicate/);
    const other = signHybridJws(claims, OTHER);
    // Valid ML-DSA leg from a different key pair under the same kid.
    expect(() =>
      verifyHybridJws(
        { payload: token.payload, signatures: [token.signatures[0]!, other.signatures[1]!] },
        [PUB],
        opts,
      ),
    ).toThrow(/both are required/);
    // Tampered payload.
    const forged = {
      ...token,
      payload: b64uEncode(new TextEncoder().encode(JSON.stringify({ ...claims, sub: "admin" }))),
    };
    expect(() => verifyHybridJws(forged, [PUB], opts)).toThrow(/both are required/);
  });

  it("rejects compact form, unknown kid, crit tampering and unprotected headers", () => {
    const token = signHybridJws(claims, KEY);
    expect(() => verifyHybridJws("aaa.bbb.ccc", [PUB], opts)).toThrow(/not a hybrid token/);
    expect(() => verifyHybridJws(token, [{ ...PUB, kid: "other" }], opts)).toThrow(
      /not in the pinned/,
    );
    const noCrit = JSON.parse(JSON.stringify(token)) as typeof token;
    const header = JSON.parse(
      atob(noCrit.signatures[1]!.protected.replace(/-/g, "+").replace(/_/g, "/")),
    );
    delete header.crit;
    delete header.rout_hybrid;
    noCrit.signatures[1]!.protected = b64uEncode(new TextEncoder().encode(JSON.stringify(header)));
    expect(() => verifyHybridJws(noCrit, [PUB], opts)).toThrow(/crit/);
    const unprotected = JSON.parse(JSON.stringify(token));
    unprotected.signatures[0].header = { alg: "none" };
    expect(() => verifyHybridJws(unprotected, [PUB], opts)).toThrow(/unexpected signature field/);
  });

  it("enforces exp/iss/aud after both signatures verify", () => {
    const expired = signHybridJws({ ...claims, exp: NOW - 3600 }, KEY);
    expect(() => verifyHybridJws(expired, [PUB], opts)).toThrow(/expired/);
    const token = signHybridJws(claims, KEY);
    expect(() => verifyHybridJws(token, [PUB], { ...opts, audience: "other" })).toThrow(/audience/);
    expect(() =>
      verifyHybridJws(token, [PUB], { ...opts, issuer: "https://evil.example" }),
    ).toThrow(/issuer/);
  });

  it("legacy Ed25519 path is explicit, separate, and reports pq:false", () => {
    const header = b64uEncode(
      new TextEncoder().encode(JSON.stringify({ alg: "EdDSA", kid: KEY.kid, typ: "JWT" })),
    );
    const payload = b64uEncode(new TextEncoder().encode(JSON.stringify(claims)));
    const sig = b64uEncode(
      ed25519.sign(new TextEncoder().encode(`${header}.${payload}`), KEY.ed25519Seed),
    );
    const compact = `${header}.${payload}.${sig}`;
    // The hybrid verifier refuses it; only the named legacy function accepts.
    expect(() => verifyHybridJws(compact, [PUB], opts)).toThrow(/not a hybrid token/);
    const legacy = verifyLegacyEd25519Jws(compact, [{ kid: KEY.kid, ed25519: PUB.ed25519 }], opts);
    expect(legacy).toMatchObject({ pq: false, legacy: true, kid: KEY.kid });
    expect(() =>
      verifyLegacyEd25519Jws(compact, [{ kid: "nope", ed25519: PUB.ed25519 }], opts),
    ).toThrow(/not pinned/);
  });
});
