import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/better-auth.server", () => ({
  resolveAuthSecret: () => ({ secret: "test-secret-test-secret-test-secret" }),
}));
const spent = vi.hoisted(() => new Set<string>());
vi.mock("@/lib/wallet/card-freeze.server", () => ({
  useTokenNonce: async (n: string) => (spent.has(n) ? false : (spent.add(n), true)),
}));

import {
  dbscRegistrationHeader,
  dbscSessionConfig,
  deviceGateDecision,
  deviceProofMessage,
  enrollmentAuthorized,
  parseDevicePublicJwk,
  type DevicePublicJwk,
} from "./device-binding";
import {
  deviceGate,
  mintBindingToken,
  mintChallengeToken,
  mintDbscEnrollChallenge,
  spendDbscEnrollChallenge,
  verifyBindingToken,
  verifyDbscProof,
  verifyWebCryptoProof,
} from "./device-binding.server";

const USER = "6f1c2b9e-1d2a-4c3b-9a8f-0e1d2c3b4a59";
const BINDING = "a".repeat(32);
const T0 = 1_800_000_000;
const b64u = (b: Uint8Array) =>
  btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

beforeEach(() => spent.clear());

async function deviceKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ]);
  expect(pair.privateKey.extractable).toBe(false);
  await expect(crypto.subtle.exportKey("jwk", pair.privateKey)).rejects.toThrow();
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const jwk: DevicePublicJwk = { kty: "EC", crv: "P-256", x: exported.x!, y: exported.y! };
  const sign = async (message: string) =>
    b64u(
      new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          pair.privateKey,
          new TextEncoder().encode(message),
        ),
      ),
    );
  return { pair, jwk, sign };
}

describe("device-binding rules", () => {
  it("refuses private or malformed JWKs", async () => {
    const { jwk } = await deviceKey();
    expect(parseDevicePublicJwk(jwk)).toEqual(jwk);
    expect(parseDevicePublicJwk({ ...jwk, d: "secret" })).toBeNull();
    expect(parseDevicePublicJwk({ ...jwk, crv: "P-384" })).toBeNull();
    expect(parseDevicePublicJwk({ ...jwk, x: "short" })).toBeNull();
  });

  it("enrolment needs fresh login or step-up, never a stolen old session", () => {
    expect(enrollmentAuthorized({ sessionCreatedAtSec: T0 - 60, stepUpVerifiedAtSec: null, nowSec: T0 })).toBe(true);
    expect(enrollmentAuthorized({ sessionCreatedAtSec: T0 - 86400, stepUpVerifiedAtSec: T0 - 30, nowSec: T0 })).toBe(true);
    expect(enrollmentAuthorized({ sessionCreatedAtSec: T0 - 86400, stepUpVerifiedAtSec: null, nowSec: T0 })).toBe(false);
    expect(enrollmentAuthorized({ sessionCreatedAtSec: null, stepUpVerifiedAtSec: null, nowSec: T0 })).toBe(false);
  });

  it("fallback is step-up, never a silent downgrade", () => {
    expect(deviceGateDecision({ enforced: true, bound: true, proofValid: false, stepUpFresh: false }))
      .toEqual({ decision: "step_up_required", reason: "bound_without_proof" });
    expect(deviceGateDecision({ enforced: true, bound: false, proofValid: false, stepUpFresh: false }))
      .toEqual({ decision: "step_up_required", reason: "unbound_enrollment_required" });
    expect(deviceGateDecision({ enforced: true, bound: true, proofValid: true, stepUpFresh: false }).decision).toBe("allow");
    expect(deviceGateDecision({ enforced: true, bound: true, proofValid: false, stepUpFresh: true }).decision).toBe("allow");
    expect(deviceGateDecision({ enforced: false, bound: false, proofValid: false, stepUpFresh: false }).decision).toBe("allow");
  });

  it("DBSC header and session config follow the draft shape", () => {
    expect(dbscRegistrationHeader("c1.abc.def")).toBe(
      '(ES256);path="/api/v1/auth/dbsc/register";challenge="c1.abc.def"',
    );
    const config = dbscSessionConfig({ sessionIdentifier: "tok", origin: "https://rout.be" });
    expect(config["refresh_url"]).toBe("/api/v1/auth/dbsc/refresh");
    expect(config["allowed_refresh_initiators"]).toEqual(["rout.be"]);
  });
});

describe("binding + challenge tokens", () => {
  it("binding token round-trips and contains no raw session token", async () => {
    const { jwk } = await deviceKey();
    const { token } = await mintBindingToken({
      userId: USER, sessionBinding: BINDING, method: "webcrypto", jwk, nowSec: T0,
    });
    expect(token).not.toContain("sessiontoken");
    const claims = await verifyBindingToken(token, T0 + 60);
    expect(claims?.userId).toBe(USER);
    expect(claims?.jwk).toEqual(jwk);
    expect(await verifyBindingToken(token + "x", T0)).toBeNull();
    expect(await verifyBindingToken(token, T0 + 31 * 24 * 3600)).toBeNull();
  });

  it("WebCrypto proof verifies once; replay and wrong purpose fail", async () => {
    const { jwk, sign } = await deviceKey();
    const { token, claims } = await mintChallengeToken({
      userId: USER, sessionBinding: BINDING, purpose: "refresh", jwk, nowSec: T0,
    });
    const signature = await sign(deviceProofMessage(claims));
    const input = {
      challengeToken: token, signature, jwk, userId: USER,
      sessionBinding: BINDING, purpose: "refresh" as const, nowSec: T0 + 10,
    };
    expect(await verifyWebCryptoProof(input)).not.toBeNull();
    expect(await verifyWebCryptoProof(input)).toBeNull(); // replay: nonce spent
    const second = await mintChallengeToken({
      userId: USER, sessionBinding: BINDING, purpose: "refresh", jwk, nowSec: T0,
    });
    const sig2 = await sign(deviceProofMessage(second.claims));
    expect(await verifyWebCryptoProof({ ...input, challengeToken: second.token, signature: sig2, purpose: "sensitive" })).toBeNull();
    expect(await verifyWebCryptoProof({ ...input, challengeToken: second.token, signature: sig2, userId: "0a7d4c1e-2b3f-4e5a-8b9c-1d2e3f4a5b6c" })).toBeNull();
    expect(await verifyWebCryptoProof({ ...input, challengeToken: second.token, signature: sig2, nowSec: T0 + 121 })).toBeNull();
  });

  it("a different device key cannot prove possession", async () => {
    const mine = await deviceKey();
    const attacker = await deviceKey();
    const { token, claims } = await mintChallengeToken({
      userId: USER, sessionBinding: BINDING, purpose: "sensitive", jwk: mine.jwk, nowSec: T0,
    });
    const forged = await attacker.sign(deviceProofMessage(claims));
    expect(await verifyWebCryptoProof({
      challengeToken: token, signature: forged, jwk: mine.jwk, userId: USER,
      sessionBinding: BINDING, purpose: "sensitive", nowSec: T0,
    })).toBeNull();
  });

  it("deviceGate: bound without proof is step-up; with proof allows", async () => {
    const { jwk, sign } = await deviceKey();
    const { token: boundCookie } = await mintBindingToken({
      userId: USER, sessionBinding: BINDING, method: "webcrypto", jwk, nowSec: T0,
    });
    const noProof = await deviceGate({
      userId: USER, sessionBinding: BINDING, boundCookie, proof: null, stepUpFresh: false, nowSec: T0,
    });
    expect(noProof.decision).toBe("step_up_required");
    const { token, claims } = await mintChallengeToken({
      userId: USER, sessionBinding: BINDING, purpose: "sensitive", jwk, nowSec: T0,
    });
    const withProof = await deviceGate({
      userId: USER, sessionBinding: BINDING, boundCookie,
      proof: { challengeToken: token, signature: await sign(deviceProofMessage(claims)) },
      stepUpFresh: false, nowSec: T0,
    });
    expect(withProof.decision).toBe("allow");
  });
});

describe("native DBSC proofs", () => {
  async function dbscJwt(jwk: DevicePublicJwk | null, challenge: string, sign: (m: string) => Promise<string>) {
    const header = { alg: "ES256", typ: "dbsc+jwt", ...(jwk ? { jwk } : {}) };
    const enc = (v: unknown) => b64u(new TextEncoder().encode(JSON.stringify(v)));
    const input = `${enc(header)}.${enc({ jti: challenge })}`;
    return `${input}.${await sign(input)}`;
  }

  it("registration proof carries the key; refresh proof must not swap it", async () => {
    const { jwk, sign } = await deviceKey();
    const challenge = await mintDbscEnrollChallenge({ userId: USER, sessionBinding: BINDING, nowSec: T0 });
    const regJwt = await dbscJwt(jwk, challenge, sign);
    expect((await verifyDbscProof({ jwt: regJwt, expectedChallenge: challenge }))?.jwk).toEqual(jwk);
    expect(await spendDbscEnrollChallenge({
      challengeToken: challenge, userId: USER, sessionBinding: BINDING, nowSec: T0,
    })).toBe(true);
    expect(await spendDbscEnrollChallenge({
      challengeToken: challenge, userId: USER, sessionBinding: BINDING, nowSec: T0,
    })).toBe(false); // replay

    const refreshJwt = await dbscJwt(null, "challenge-2", sign);
    expect(await verifyDbscProof({ jwt: refreshJwt, expectedChallenge: "challenge-2", boundJwk: jwk })).not.toBeNull();
    const swapJwt = await dbscJwt(jwk, "challenge-2", sign);
    expect(await verifyDbscProof({ jwt: swapJwt, expectedChallenge: "challenge-2", boundJwk: jwk })).toBeNull();
    expect(await verifyDbscProof({ jwt: refreshJwt, expectedChallenge: "other", boundJwk: jwk })).toBeNull();
  });
});
