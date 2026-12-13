/**
 * 6B phase 3 — Device Flow (RFC 8628) and private_key_jwt client
 * authentication (RFC 7523) rules. Pure and browser-safe: code shapes,
 * polling errors and assertion validation. Persistence and token minting
 * live in device-flow.server.ts / db/0320.
 *
 * Anti-phishing is a property of the flow, not copy alone: the user code
 * is short-lived (10 min), single-decision, shown on the device that
 * started the flow, and approval requires the member's own session on
 * rout.be — the verification page never auto-approves from a
 * verification_uri_complete link and warns against codes received from
 * someone else (RFC 8628 §5.4).
 */
import { isPublicJwk, parseJws, verifyJws, type PublicJwk } from "@/lib/eudi/jose";

export const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";
export const DEVICE_CODE_TTL_SECONDS = 600;
export const DEVICE_POLL_INTERVAL_SECONDS = 5;

/**
 * User-code alphabet: consonants only, no vowels (no accidental words),
 * no look-alikes (0/O, 1/I/L). 8 symbols from 20 = 2.56e10 codes; with a
 * 10-minute life and per-member lookup rate limits, guessing is not a
 * practical path — and a guessed code still needs the victim's session
 * to approve anything.
 */
export const USER_CODE_ALPHABET = "BCDFGHJKMNPQRSTVWXZ";
export const USER_CODE_LENGTH = 8;

/** User code from caller-supplied randomness (rejection-sampled, unbiased). */
export function userCodeFromRandom(bytes: Uint8Array): string {
  const limit = Math.floor(256 / USER_CODE_ALPHABET.length) * USER_CODE_ALPHABET.length;
  let out = "";
  for (const b of bytes) {
    if (b >= limit) continue;
    out += USER_CODE_ALPHABET[b % USER_CODE_ALPHABET.length];
    if (out.length === USER_CODE_LENGTH) break;
  }
  if (out.length !== USER_CODE_LENGTH) throw new Error("not_enough_randomness");
  return `${out.slice(0, 4)}-${out.slice(4)}`;
}

/** What the member typed -> canonical `XXXX-XXXX`, or null when malformed. */
export function normalizeUserCode(input: string): string | null {
  const compact = input.toUpperCase().replace(/[\s-]/g, "");
  if (compact.length !== USER_CODE_LENGTH) return null;
  if (![...compact].every((c) => USER_CODE_ALPHABET.includes(c))) return null;
  return `${compact.slice(0, 4)}-${compact.slice(4)}`;
}

/** RFC 8628 §3.5 polling outcomes the token endpoint can answer. */
export const DEVICE_POLL_ERRORS = [
  "authorization_pending",
  "slow_down",
  "access_denied",
  "expired_token",
  "invalid_grant",
] as const;
export type DevicePollError = (typeof DEVICE_POLL_ERRORS)[number];

export function isDevicePollError(value: unknown): value is DevicePollError {
  return typeof value === "string" && (DEVICE_POLL_ERRORS as readonly string[]).includes(value);
}

/* ------------------------------------------------------- private_key_jwt -- */

export type ClientJwk = PublicJwk & { kid?: string };

/**
 * Inline JWKS a dynamic client may register for private_key_jwt: 1-5
 * public ES256/Ed25519 keys, no private members, unique kids when
 * present. `jwks_uri` is deliberately not fetched (SSRF surface); a
 * client that cannot inline its keys stays a public PKCE client.
 */
export function validateClientJwks(
  input: unknown,
): { ok: true; jwks: { keys: ClientJwk[] } } | { ok: false; error: string } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "jwks must be an object with a keys array" };
  }
  const keys = (input as Record<string, unknown>)["keys"];
  if (!Array.isArray(keys) || keys.length < 1 || keys.length > 5) {
    return { ok: false, error: "jwks.keys must list 1-5 public keys" };
  }
  const out: ClientJwk[] = [];
  const kids = new Set<string>();
  for (const raw of keys) {
    if (!isPublicJwk(raw)) {
      return {
        ok: false,
        error: "jwks keys must be public ES256 (P-256) or Ed25519 keys without private members",
      };
    }
    const kid = (raw as Record<string, unknown>)["kid"];
    if (kid !== undefined) {
      if (typeof kid !== "string" || kid.length < 1 || kid.length > 100 || kids.has(kid)) {
        return { ok: false, error: "jwks kid values must be unique strings of 1-100 characters" };
      }
      kids.add(kid);
      out.push({ ...raw, kid });
    } else {
      out.push({ ...raw });
    }
  }
  return { ok: true, jwks: { keys: out } };
}

export type ClientAssertionDecision =
  { ok: true; clientId: string; jti: string; expiresAt: number } | { ok: false; error: string };

/**
 * RFC 7523 §3 client assertion: signed by a registered key, iss = sub =
 * client_id, aud = issuer or token endpoint, exp within 5 minutes, iat
 * not in the future, jti present (replay is claimed in the database by
 * the caller). Algorithms are ES256/EdDSA only — no RSA, no none, no
 * embedded jwk/x5c (the registered key decides, never the assertion).
 */
export function verifyClientAssertion(input: {
  assertion: string;
  clientId: string;
  issuer: string;
  tokenEndpoint: string;
  jwks: { keys: ClientJwk[] } | null;
  nowSeconds: number;
  /** FAPI 2.0: aud must be exactly the issuer identifier, as a string. */
  strictAudience?: boolean;
}): ClientAssertionDecision {
  const fail = (error: string): ClientAssertionDecision => ({ ok: false, error });
  if (!input.jwks || input.jwks.keys.length === 0) return fail("client has no registered keys");
  let jws;
  try {
    jws = parseJws(input.assertion, 8192);
  } catch {
    return fail("client_assertion is not a compact JWS");
  }
  const { header: h, payload: p } = jws;
  const alg = h["alg"];
  if (alg !== "ES256" && alg !== "EdDSA")
    return fail("client_assertion alg must be ES256 or EdDSA");
  if ("jwk" in h || "x5c" in h || "jku" in h || "x5u" in h) {
    return fail("client_assertion must not carry its own key material");
  }
  if ("crit" in h) return fail("client_assertion crit extensions are not supported");
  const kid = h["kid"];
  if (kid !== undefined && typeof kid !== "string") return fail("client_assertion kid is invalid");
  const candidates = input.jwks.keys.filter(
    (k) =>
      (alg === "ES256" ? k.kty === "EC" : k.kty === "OKP") && (kid === undefined || k.kid === kid),
  );
  if (candidates.length === 0) return fail("no registered key matches the assertion");
  if (!candidates.some((k) => verifyJws(alg, k, jws.signingInput, jws.signature))) {
    return fail("client_assertion signature does not verify");
  }
  if (p["iss"] !== input.clientId || p["sub"] !== input.clientId) {
    return fail("client_assertion iss and sub must be the client_id");
  }
  const aud = p["aud"];
  if (input.strictAudience) {
    // No token-endpoint aud, no array form: one exact issuer string.
    if (aud !== input.issuer) return fail("client_assertion aud must be the issuer");
  } else {
    const audiences = typeof aud === "string" ? [aud] : Array.isArray(aud) ? aud : [];
    if (!audiences.includes(input.issuer) && !audiences.includes(input.tokenEndpoint)) {
      return fail("client_assertion aud must be the issuer or token endpoint");
    }
  }
  const exp = p["exp"];
  const iat = p["iat"];
  const jti = p["jti"];
  if (typeof exp !== "number" || !Number.isFinite(exp) || exp <= input.nowSeconds) {
    return fail("client_assertion is expired");
  }
  if (exp - input.nowSeconds > 300) return fail("client_assertion exp is more than 5 minutes out");
  if (typeof iat !== "number" || !Number.isFinite(iat) || iat > input.nowSeconds + 60) {
    return fail("client_assertion iat is in the future");
  }
  if (typeof jti !== "string" || jti.length < 8 || jti.length > 128) {
    return fail("client_assertion jti is required (8-128 characters)");
  }
  return { ok: true, clientId: input.clientId, jti, expiresAt: exp };
}
