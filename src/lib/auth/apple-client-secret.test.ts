// @vitest-environment node
import { generateKeyPairSync, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  APPLE_AUDIENCE,
  APPLE_JWT_TTL_SEC,
  mintAppleClientSecret,
  resolveAppleClientSecret,
} from "./apple-client-secret.server";

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const NOW = 1_800_000_000;
const CONFIG = {
  teamId: "ABCDE12345",
  keyId: "FGHIJ67890",
  privateKeyPem: pem,
  clientId: "be.rout.signin",
};

function decode(part: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<string, unknown>;
}

describe("Apple .p8 client-secret minting", () => {
  it("mints an ES256 JWT Apple accepts: kid header, team iss, Services-ID sub", () => {
    const jwt = mintAppleClientSecret(CONFIG, NOW);
    const [header, claims, signature] = jwt.split(".") as [string, string, string];
    expect(decode(header)).toEqual({ alg: "ES256", kid: "FGHIJ67890", typ: "JWT" });
    expect(decode(claims)).toEqual({
      iss: "ABCDE12345",
      iat: NOW,
      exp: NOW + APPLE_JWT_TTL_SEC,
      aud: APPLE_AUDIENCE,
      sub: "be.rout.signin",
    });
    // Inside Apple's 6-month cap, with margin.
    expect(APPLE_JWT_TTL_SEC).toBeLessThan(15_777_000);
    const ok = verify(
      "sha256",
      Buffer.from(`${header}.${claims}`),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(signature, "base64url"),
    );
    expect(ok).toBe(true);
  });

  it("accepts the \\n-escaped PEM env form", () => {
    const jwt = mintAppleClientSecret(
      { ...CONFIG, privateKeyPem: pem.replaceAll("\n", "\\n") },
      NOW,
    );
    expect(jwt.split(".")).toHaveLength(3);
  });

  it("refuses malformed team/key ids and non-EC keys", () => {
    expect(() => mintAppleClientSecret({ ...CONFIG, teamId: "short" }, NOW)).toThrow();
    expect(() => mintAppleClientSecret({ ...CONFIG, keyId: "lowercase1" }, NOW)).toThrow();
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    expect(() =>
      mintAppleClientSecret(
        { ...CONFIG, privateKeyPem: rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString() },
        NOW,
      ),
    ).toThrow();
  });

  it("resolve prefers the minted JWT, falls back to the static secret", () => {
    const env = {
      APPLE_CLIENT_ID: "be.rout.signin",
      APPLE_CLIENT_SECRET: "static-jwt",
      APPLE_SIGNIN_TEAM_ID: "ABCDE12345",
      APPLE_SIGNIN_KEY_ID: "FGHIJ67890",
      APPLE_SIGNIN_PRIVATE_KEY_P8: pem,
    };
    const minted = resolveAppleClientSecret(env, NOW);
    expect(minted).not.toBe("static-jwt");
    expect(minted!.split(".")).toHaveLength(3);
    // Cached within validity.
    expect(resolveAppleClientSecret(env, NOW + 3600)).toBe(minted);
    // No triple: static secret, exactly as before.
    expect(
      resolveAppleClientSecret({ APPLE_CLIENT_ID: "be.rout.signin", APPLE_CLIENT_SECRET: "static-jwt" }, NOW),
    ).toBe("static-jwt");
    // Malformed .p8: fail closed to the static secret, never throw.
    expect(
      resolveAppleClientSecret({ ...env, APPLE_SIGNIN_PRIVATE_KEY_P8: "not a key" }, NOW),
    ).toBe("static-jwt");
    // Nothing configured: provider stays off.
    expect(resolveAppleClientSecret({}, NOW)).toBeNull();
  });
});
