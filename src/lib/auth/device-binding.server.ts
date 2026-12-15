/**
 * Device-bound sessions on the server (CEILING-6): minting and verifying the
 * signed binding/challenge tokens and the ECDSA proofs, for both native
 * DBSC and the WebCrypto fallback. Rules live in device-binding.ts.
 *
 * Storage: none. The binding token itself (HMAC-signed under its own label,
 * never containing a raw session token) is the record; the bound cookie
 * carries it for DEVICE_BOUND_TTL_SEC at a time and is only re-issued after
 * a fresh proof of possession. Challenge nonces are spent once through the
 * existing `rout_card_token_use` definer, fail-closed: a replayed proof, or
 * a database that cannot record the spend, is refused.
 *
 * Enforcement is opt-in via ROUT_DEVICE_BINDING=1 so rollout can enrol
 * devices first; with the flag off, endpoints still work for enrolment
 * testing but no gate blocks anyone and no DBSC header is advertised.
 */
import { hmacSha256Hex } from "@/lib/audit-chain";
import {
  DEVICE_BINDING_TTL_SEC,
  DEVICE_CHALLENGE_TTL_SEC,
  deviceGateDecision,
  deviceProofMessage,
  jwkThumbprintInput,
  parseBindingClaims,
  parseChallengeClaims,
  parseDbscProof,
  parseDevicePublicJwk,
  type DeviceBindingClaims,
  type DeviceBindingMethod,
  type DeviceChallengeClaims,
  type DeviceGateDecision,
  type DeviceProofPurpose,
  type DevicePublicJwk,
} from "./device-binding";
import { constantTimeEqual } from "./sudo-rules";

export function deviceBindingEnforced(): boolean {
  return process.env["ROUT_DEVICE_BINDING"] === "1";
}

async function bindingKey(): Promise<string> {
  const { resolveAuthSecret } = await import("@/lib/better-auth.server");
  const s = resolveAuthSecret();
  if (!s) throw new Error("auth secret missing");
  // Own label: a sudo/step-up signature can never pass as a binding token.
  return `device-binding:${s.secret}`;
}

const b64uEncode = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const b64uDecode = (text: string): Uint8Array | null => {
  if (!/^[A-Za-z0-9_-]+$/.test(text)) return null;
  try {
    const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
};

function newJti(): string {
  return b64uEncode(crypto.getRandomValues(new Uint8Array(16)));
}

async function signToken(kind: "b1" | "c1", claims: object): Promise<string> {
  const payload = `${kind}.${b64uEncode(new TextEncoder().encode(JSON.stringify(claims)))}`;
  return `${payload}.${await hmacSha256Hex(await bindingKey(), payload)}`;
}

async function verifyToken<T>(
  raw: string | null | undefined,
  kind: "b1" | "c1",
  parse: (value: unknown, nowSec: number) => T | null,
  nowSec: number,
): Promise<T | null> {
  if (!raw || raw.length > 2048) return null;
  const parts = raw.split(".");
  if (parts.length !== 3 || parts[0] !== kind) return null;
  const payload = `${parts[0]}.${parts[1]}`;
  if (!constantTimeEqual(parts[2]!, await hmacSha256Hex(await bindingKey(), payload))) return null;
  const bytes = b64uDecode(parts[1]!);
  if (!bytes) return null;
  try {
    return parse(JSON.parse(new TextDecoder().decode(bytes)), nowSec);
  } catch {
    return null;
  }
}

/** SHA-256 JWK thumbprint, hex. */
export async function deviceThumbprint(jwk: DevicePublicJwk): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(jwkThumbprintInput(jwk)),
  );
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function mintBindingToken(input: {
  userId: string;
  sessionBinding: string;
  method: DeviceBindingMethod;
  jwk: DevicePublicJwk;
  nowSec?: number;
}): Promise<{ token: string; claims: DeviceBindingClaims }> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const claims: DeviceBindingClaims = {
    v: 1,
    userId: input.userId,
    sessionBinding: input.sessionBinding,
    method: input.method,
    jwk: input.jwk,
    iatSec: nowSec,
    expSec: nowSec + DEVICE_BINDING_TTL_SEC,
    jti: newJti(),
  };
  return { token: await signToken("b1", claims), claims };
}

export async function verifyBindingToken(
  raw: string | null | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<DeviceBindingClaims | null> {
  return verifyToken(raw, "b1", parseBindingClaims, nowSec);
}

export async function mintChallengeToken(input: {
  userId: string;
  sessionBinding: string;
  purpose: DeviceProofPurpose;
  jwk: DevicePublicJwk;
  nowSec?: number;
}): Promise<{ token: string; claims: DeviceChallengeClaims }> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const claims: DeviceChallengeClaims = {
    v: 1,
    userId: input.userId,
    sessionBinding: input.sessionBinding,
    purpose: input.purpose,
    thumbprint: await deviceThumbprint(input.jwk),
    iatSec: nowSec,
    expSec: nowSec + DEVICE_CHALLENGE_TTL_SEC,
    jti: newJti(),
  };
  return { token: await signToken("c1", claims), claims };
}

export async function verifyChallengeToken(
  raw: string | null | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<DeviceChallengeClaims | null> {
  return verifyToken(raw, "c1", parseChallengeClaims, nowSec);
}

async function importPublicKey(jwk: DevicePublicJwk): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    { ...jwk, ext: true, key_ops: ["verify"] },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}

async function verifyEcdsa(
  jwk: DevicePublicJwk,
  signatureB64u: string,
  message: string,
): Promise<boolean> {
  const signature = b64uDecode(signatureB64u);
  // ES256 signatures are raw r||s, exactly 64 bytes. DER is refused.
  if (!signature || signature.length !== 64) return false;
  try {
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      await importPublicKey(jwk),
      signature as BufferSource,
      new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}

/** Spends a challenge nonce once; storage failure fails closed. */
export async function spendDeviceChallenge(claims: DeviceChallengeClaims): Promise<boolean> {
  return spendChallenge(claims);
}

async function spendChallenge(claims: DeviceChallengeClaims): Promise<boolean> {
  const { useTokenNonce } = await import("@/lib/wallet/card-freeze.server");
  const expMs = (claims.expSec + 60) * 1000;
  const first = await useTokenNonce(`device-binding:${claims.jti}`, expMs).catch(() => null);
  return first === true;
}

/**
 * Verifies a WebCrypto proof: challenge token + base64url ECDSA signature
 * over deviceProofMessage(challenge), from the key the challenge names.
 * The nonce is spent only after the signature checks out, so a garbage
 * signature cannot burn a legitimate challenge.
 */
export async function verifyWebCryptoProof(input: {
  challengeToken: string;
  signature: string;
  jwk: DevicePublicJwk;
  userId: string;
  sessionBinding: string;
  purpose: DeviceProofPurpose;
  nowSec?: number;
  spend?: (claims: DeviceChallengeClaims) => Promise<boolean>;
}): Promise<DeviceChallengeClaims | null> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const challenge = await verifyChallengeToken(input.challengeToken, nowSec);
  if (!challenge) return null;
  if (challenge.userId !== input.userId) return null;
  if (!constantTimeEqual(challenge.sessionBinding, input.sessionBinding)) return null;
  if (challenge.purpose !== input.purpose) return null;
  if (!constantTimeEqual(challenge.thumbprint, await deviceThumbprint(input.jwk))) return null;
  if (!(await verifyEcdsa(input.jwk, input.signature, deviceProofMessage(challenge)))) return null;
  if (!(await (input.spend ?? spendChallenge)(challenge))) return null;
  return challenge;
}

/**
 * Verifies a native DBSC proof JWT. Registration proofs carry the new
 * public JWK in the header and sign the registration challenge as `jti`;
 * refresh proofs carry no JWK and are checked against the bound key.
 * `expectedChallenge` is the exact challenge string we issued.
 */
export async function verifyDbscProof(input: {
  jwt: string;
  expectedChallenge: string;
  boundJwk?: DevicePublicJwk;
}): Promise<{ jwk: DevicePublicJwk } | null> {
  const proof = parseDbscProof(input.jwt);
  if (!proof) return null;
  if (proof.payload.jti !== input.expectedChallenge) return null;
  let jwk: DevicePublicJwk | null;
  if (input.boundJwk) {
    if (proof.header.jwk !== undefined) return null; // refresh must not swap keys
    jwk = input.boundJwk;
  } else {
    jwk = parseDevicePublicJwk(proof.header.jwk);
    if (!jwk) return null;
  }
  if (!(await verifyEcdsa(jwk, proof.signature, proof.signingInput))) return null;
  return { jwk };
}

/**
 * Gate for a sensitive action: valid bound cookie + fresh device proof, or
 * a fresh step-up, or (flag off and never bound) the legacy path. Anything
 * else is step_up_required — see deviceGateDecision.
 */
export async function deviceGate(input: {
  userId: string;
  sessionBinding: string;
  boundCookie: string | undefined;
  proof: { challengeToken: string; signature: string } | null;
  stepUpFresh: boolean;
  nowSec?: number;
  spend?: (claims: DeviceChallengeClaims) => Promise<boolean>;
}): Promise<DeviceGateDecision & { binding: DeviceBindingClaims | null }> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const binding = await verifyBindingToken(input.boundCookie, nowSec);
  const bound =
    !!binding &&
    binding.userId === input.userId &&
    constantTimeEqual(binding.sessionBinding, input.sessionBinding);
  let proofValid = false;
  if (bound && input.proof) {
    proofValid = !!(await verifyWebCryptoProof({
      challengeToken: input.proof.challengeToken,
      signature: input.proof.signature,
      jwk: binding.jwk,
      userId: input.userId,
      sessionBinding: input.sessionBinding,
      purpose: "sensitive",
      nowSec,
      spend: input.spend,
    }));
  }
  return {
    ...deviceGateDecision({
      enforced: deviceBindingEnforced(),
      bound,
      proofValid,
      stepUpFresh: input.stepUpFresh,
    }),
    binding: bound ? binding : null,
  };
}

/** Sentinel thumbprint for a DBSC enrolment challenge: key not yet known. */
export const DBSC_ENROLL_THUMBPRINT = "0".repeat(64);

/**
 * DBSC registration challenge: a signed enrol challenge whose thumbprint is
 * the sentinel above, because the browser generates the key only after
 * seeing the Secure-Session-Registration header. The whole token is the
 * challenge string the browser copies into the proof JWT's `jti`.
 */
export async function mintDbscEnrollChallenge(input: {
  userId: string;
  sessionBinding: string;
  nowSec?: number;
}): Promise<string> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const claims: DeviceChallengeClaims = {
    v: 1,
    userId: input.userId,
    sessionBinding: input.sessionBinding,
    purpose: "enroll",
    thumbprint: DBSC_ENROLL_THUMBPRINT,
    iatSec: nowSec,
    expSec: nowSec + DEVICE_CHALLENGE_TTL_SEC,
    jti: newJti(),
  };
  return signToken("c1", claims);
}

/** Verifies + spends a DBSC enrolment challenge for this member/session. */
export async function spendDbscEnrollChallenge(input: {
  challengeToken: string;
  userId: string;
  sessionBinding: string;
  nowSec?: number;
  spend?: (claims: DeviceChallengeClaims) => Promise<boolean>;
}): Promise<boolean> {
  const claims = await verifyChallengeToken(
    input.challengeToken,
    input.nowSec ?? Math.floor(Date.now() / 1000),
  );
  if (!claims || claims.purpose !== "enroll") return false;
  if (claims.thumbprint !== DBSC_ENROLL_THUMBPRINT) return false;
  if (claims.userId !== input.userId) return false;
  if (!constantTimeEqual(claims.sessionBinding, input.sessionBinding)) return false;
  return (input.spend ?? spendChallenge)(claims);
}

export type DeviceRequestContext = {
  userId: string;
  sessionBinding: string;
  sessionCreatedAtSec: number | null;
  stepUpVerifiedAtSec: number | null;
  boundCookie: string | undefined;
};

/**
 * Shared request context for the device-binding endpoints: signed-in member,
 * HMAC session binding (raw token never leaves this function), session age
 * for the enrolment gate, and any fresh step-up proof.
 */
export async function deviceRequestContext(request: Request): Promise<DeviceRequestContext | null> {
  const { currentUser } = await import("@/lib/auth/session.server");
  const user = await currentUser().catch(() => null);
  if (!user) return null;
  const { readCookieHeader, STEP_UP_COOKIE } = await import("./step-up-rules").then(async (m) => ({
    readCookieHeader: (await import("./sudo-rules")).readCookieHeader,
    STEP_UP_COOKIE: m.STEP_UP_COOKIE,
  }));
  const header = request.headers.get("cookie");
  const { sessionBinding, sessionTokenFromReader } = await import("./sudo.server");
  const sessionToken = sessionTokenFromReader((name) => readCookieHeader(header, name));
  if (!sessionToken) return null;
  let sessionCreatedAtSec: number | null = null;
  try {
    const { createRoutAuth } = await import("@/lib/better-auth.server");
    const result = await createRoutAuth(request).api.getSession({ headers: request.headers });
    const created = (result as { session?: { createdAt?: unknown } } | null)?.session?.createdAt;
    const ms = created instanceof Date ? created.getTime() : Date.parse(String(created ?? ""));
    if (Number.isFinite(ms)) sessionCreatedAtSec = Math.floor(ms / 1000);
  } catch {
    sessionCreatedAtSec = null;
  }
  const { verifyStepUpProof } = await import("./step-up.server");
  const proof = await verifyStepUpProof(readCookieHeader(header, STEP_UP_COOKIE), user.id).catch(
    () => null,
  );
  const { DEVICE_BOUND_COOKIE } = await import("./device-binding");
  return {
    userId: user.id,
    sessionBinding: await sessionBinding(sessionToken),
    sessionCreatedAtSec,
    stepUpVerifiedAtSec: proof?.verifiedAtSec ?? null,
    boundCookie: readCookieHeader(header, DEVICE_BOUND_COOKIE),
  };
}
