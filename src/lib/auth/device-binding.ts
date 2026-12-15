/**
 * Device-bound session credentials: pure rules (CEILING-6).
 *
 * Two transports share one binding model:
 *
 * - Native DBSC (W3C Device Bound Session Credentials draft): the browser
 *   generates a hardware-backed ES256 key pair, registers it at
 *   `/api/v1/auth/dbsc/register` and proves possession at refresh time by
 *   signing a server challenge (`Secure-Session-Challenge` /
 *   `Secure-Session-Response`, a `dbsc+jwt`). Support is Chrome-only today
 *   and hardware-dependent; everywhere else the browser simply never
 *   registers, which must never silently downgrade a bound session.
 * - WebCrypto fallback: an ECDSA P-256 key pair generated with
 *   `extractable: false`, kept as a CryptoKey in IndexedDB. The private key
 *   cannot be exported by page script (XSS can still *use* it while the
 *   page lives — that limit is documented, not hidden); only the public
 *   JWK ever leaves the browser.
 *
 * The server stores nothing and no raw session token ever enters a binding:
 * the binding credential is an HMAC-signed token (see
 * device-binding.server.ts) carrying the member id, an HMAC binding of the
 * sign-in session, the public JWK and an expiry. A stolen binding token
 * alone is useless without the private key; a stolen session cookie alone
 * cannot refresh or open sensitive actions once bound — it gets
 * `step_up_required`, never a silent pass.
 */

/** Short-lived bound cookie refreshed by DBSC / WebCrypto proof. */
export const DEVICE_BOUND_COOKIE = "__Host-rout_device_bound";
/** Bound-cookie lifetime: proof of possession at least this often. */
export const DEVICE_BOUND_TTL_SEC = 600;
/** Binding credential lifetime (the signed token inside the cookie). */
export const DEVICE_BINDING_TTL_SEC = 30 * 24 * 60 * 60;
/** Challenge lifetime; a proof for an older challenge is refused. */
export const DEVICE_CHALLENGE_TTL_SEC = 120;
/** Enrollment needs a session this fresh, or a fresh step-up proof. */
export const DEVICE_ENROLL_FRESH_SEC = 300;

export const DBSC_REGISTER_PATH = "/api/v1/auth/dbsc/register";
export const DBSC_REFRESH_PATH = "/api/v1/auth/dbsc/refresh";

export type DeviceBindingMethod = "dbsc" | "webcrypto";
export type DeviceProofPurpose = "enroll" | "refresh" | "sensitive";

/** Public half of the device key. `d` (private) must never be present. */
export type DevicePublicJwk = { kty: "EC"; crv: "P-256"; x: string; y: string };

const B64U = /^[A-Za-z0-9_-]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BINDING = /^[0-9a-f]{32}$/;

/** Strict P-256 public JWK shape; anything else (incl. a private `d`) is null. */
export function parseDevicePublicJwk(value: unknown): DevicePublicJwk | null {
  if (!value || typeof value !== "object") return null;
  const jwk = value as Record<string, unknown>;
  if ("d" in jwk) return null;
  if (jwk["kty"] !== "EC" || jwk["crv"] !== "P-256") return null;
  const x = jwk["x"];
  const y = jwk["y"];
  // A P-256 coordinate is 32 bytes = 43 base64url chars without padding.
  if (typeof x !== "string" || typeof y !== "string") return null;
  if (!B64U.test(x) || !B64U.test(y) || x.length !== 43 || y.length !== 43) return null;
  return { kty: "EC", crv: "P-256", x, y };
}

/** RFC 7638 thumbprint input: canonical JSON of the required members. */
export function jwkThumbprintInput(jwk: DevicePublicJwk): string {
  return JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
}

export type DeviceBindingClaims = {
  v: 1;
  userId: string;
  /** HMAC binding of the sign-in session; never the raw session token. */
  sessionBinding: string;
  method: DeviceBindingMethod;
  jwk: DevicePublicJwk;
  iatSec: number;
  expSec: number;
  jti: string;
};

export type DeviceChallengeClaims = {
  v: 1;
  userId: string;
  sessionBinding: string;
  purpose: DeviceProofPurpose;
  /** SHA-256 thumbprint (hex) of the key that must sign. */
  thumbprint: string;
  iatSec: number;
  expSec: number;
  jti: string;
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object";
}

export function parseBindingClaims(value: unknown, nowSec: number): DeviceBindingClaims | null {
  if (!isRecord(value) || value["v"] !== 1) return null;
  const { userId, sessionBinding, method, iatSec, expSec, jti } = value;
  const jwk = parseDevicePublicJwk(value["jwk"]);
  if (!jwk) return null;
  if (typeof userId !== "string" || !UUID.test(userId)) return null;
  if (typeof sessionBinding !== "string" || !BINDING.test(sessionBinding)) return null;
  if (method !== "dbsc" && method !== "webcrypto") return null;
  if (!Number.isSafeInteger(iatSec) || !Number.isSafeInteger(expSec)) return null;
  if (typeof jti !== "string" || !B64U.test(jti) || jti.length < 16 || jti.length > 64) return null;
  const iat = iatSec as number;
  const exp = expSec as number;
  if (exp - iat !== DEVICE_BINDING_TTL_SEC) return null;
  if (iat > nowSec + 5 || nowSec >= exp) return null;
  return { v: 1, userId, sessionBinding, method, jwk, iatSec: iat, expSec: exp, jti };
}

export function parseChallengeClaims(value: unknown, nowSec: number): DeviceChallengeClaims | null {
  if (!isRecord(value) || value["v"] !== 1) return null;
  const { userId, sessionBinding, purpose, thumbprint, iatSec, expSec, jti } = value;
  if (typeof userId !== "string" || !UUID.test(userId)) return null;
  if (typeof sessionBinding !== "string" || !BINDING.test(sessionBinding)) return null;
  if (purpose !== "enroll" && purpose !== "refresh" && purpose !== "sensitive") return null;
  if (typeof thumbprint !== "string" || !/^[0-9a-f]{64}$/.test(thumbprint)) return null;
  if (!Number.isSafeInteger(iatSec) || !Number.isSafeInteger(expSec)) return null;
  if (typeof jti !== "string" || !B64U.test(jti) || jti.length < 16 || jti.length > 64) return null;
  const iat = iatSec as number;
  const exp = expSec as number;
  if (exp - iat !== DEVICE_CHALLENGE_TTL_SEC) return null;
  if (iat > nowSec + 5 || nowSec >= exp) return null;
  return { v: 1, userId, sessionBinding, purpose, thumbprint, iatSec: iat, expSec: exp, jti };
}

/**
 * Canonical bytes the WebCrypto key signs. Purpose, challenge id, member and
 * session binding are all inside the signature, so a proof cannot be moved
 * to another purpose, session or member.
 */
export function deviceProofMessage(challenge: DeviceChallengeClaims): string {
  return [
    "rout-device-binding-v1",
    challenge.purpose,
    challenge.jti,
    challenge.userId,
    challenge.sessionBinding,
    challenge.thumbprint,
    String(challenge.expSec),
  ].join(".");
}

/**
 * Enrollment gate: a stolen long-lived session must not be able to enrol an
 * attacker's key and lock the member out. Only a just-created session
 * (fresh login) or a fresh step-up proof may enrol.
 */
export function enrollmentAuthorized(input: {
  sessionCreatedAtSec: number | null;
  stepUpVerifiedAtSec: number | null;
  nowSec: number;
}): boolean {
  const fresh = (at: number | null) =>
    at !== null && at <= input.nowSec + 5 && input.nowSec - at <= DEVICE_ENROLL_FRESH_SEC;
  return fresh(input.sessionCreatedAtSec) || fresh(input.stepUpVerifiedAtSec);
}

export type DeviceGateDecision =
  | { decision: "allow"; via: "device-proof" | "step-up" | "unbound" }
  | { decision: "step_up_required"; reason: "bound_without_proof" | "unbound_enrollment_required" };

/**
 * The fallback rule, in one place: once a session is bound (or binding is
 * enforced), missing/invalid device proof is answered with step-up, never
 * with a silent pass. A fresh step-up always satisfies the gate (that is
 * the documented recovery path when a device key is lost).
 */
export function deviceGateDecision(input: {
  enforced: boolean;
  bound: boolean;
  proofValid: boolean;
  stepUpFresh: boolean;
}): DeviceGateDecision {
  if (input.proofValid) return { decision: "allow", via: "device-proof" };
  if (input.stepUpFresh) return { decision: "allow", via: "step-up" };
  if (input.bound)
    return { decision: "step_up_required", reason: "bound_without_proof" };
  if (input.enforced)
    return { decision: "step_up_required", reason: "unbound_enrollment_required" };
  return { decision: "allow", via: "unbound" };
}

/** `Secure-Session-Registration` header value (W3C DBSC §9.1), ES256 only. */
export function dbscRegistrationHeader(challenge: string): string {
  if (!B64U.test(challenge) && !challenge.includes(".")) throw new Error("dbsc_challenge_invalid");
  return `(ES256);path="${DBSC_REGISTER_PATH}";challenge="${challenge}"`;
}

/** JSON session instructions returned by the DBSC registration endpoint (§9.6). */
export function dbscSessionConfig(input: {
  sessionIdentifier: string;
  origin: string;
}): Record<string, unknown> {
  return {
    session_identifier: input.sessionIdentifier,
    refresh_url: DBSC_REFRESH_PATH,
    scope: { origin: input.origin, include_site: false, scope_specification: [] },
    credentials: [
      {
        type: "cookie",
        name: DEVICE_BOUND_COOKIE,
        attributes: "Path=/; Secure; HttpOnly; SameSite=Lax",
      },
    ],
    allowed_refresh_initiators: [new URL(input.origin).hostname],
  };
}

export type DbscProof = {
  header: { alg: string; typ: string; jwk?: unknown };
  payload: { jti?: unknown; authorization?: unknown };
  signingInput: string;
  signature: string;
};

/** Structural parse of a `dbsc+jwt` proof; signature check is server-side. */
export function parseDbscProof(jwt: string): DbscProof | null {
  if (jwt.length > 4096) return null;
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  const decode = (part: string): unknown => {
    try {
      const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
      const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
      return JSON.parse(atob(padded));
    } catch {
      return null;
    }
  };
  const header = decode(parts[0]!);
  const payload = decode(parts[1]!);
  if (!isRecord(header) || !isRecord(payload)) return null;
  if (header["typ"] !== "dbsc+jwt" || header["alg"] !== "ES256") return null;
  if (!B64U.test(parts[2]!)) return null;
  return {
    header: { alg: "ES256", typ: "dbsc+jwt", jwk: header["jwk"] },
    payload: { jti: payload["jti"], authorization: payload["authorization"] },
    signingInput: `${parts[0]}.${parts[1]}`,
    signature: parts[2]!,
  };
}

export function deviceBoundSetCookie(value: string, maxAgeSec = DEVICE_BOUND_TTL_SEC): string {
  return `${DEVICE_BOUND_COOKIE}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}`;
}

export function deviceBoundClearCookie(): string {
  return `${DEVICE_BOUND_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`;
}
