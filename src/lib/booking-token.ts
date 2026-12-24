import { createHmac, timingSafeEqual } from "node:crypto";

/** Accept/decline links stay valid for 14 days. */
export const BOOKING_TOKEN_TTL_SECONDS = 14 * 24 * 60 * 60;

/** Small allowance for clock skew between the signing and verifying host. */
const MAX_CLOCK_SKEW_SECONDS = 300;

type Env = Record<string, string | undefined>;
type Action = "accept" | "decline";

/**
 * Secrets for booking approval tokens, split by purpose:
 * - `dedicated` signs new (v3) tokens; only dedicated secrets
 *   (`dedicatedCandidates`, for a rotation window) may verify them. The
 *   signing secret comes from BOOKING_SIGNING_SECRET, or from the older
 *   dedicated alias BOOKING_TOKEN_SECRET when the canonical name is unset.
 * - `legacy` lists every candidate that may have signed a pre-v3 token,
 *   including BETTER_AUTH_SECRET, which older code fell back to. Legacy
 *   candidates only ever verify legacy-format tokens, and only until
 *   those tokens expire; they never sign and never verify v3 tokens.
 */
export interface BookingTokenSecrets {
  /** The one secret new v3 tokens are signed with, or null when unusable. */
  dedicated: string | null;
  /** Dedicated secrets that may verify v3 tokens (rotation window). */
  dedicatedCandidates: string[];
  /** Candidates that may verify legacy tokens only, until they expire. */
  legacy: string[];
}

const usable = (s: string | undefined): s is string => typeof s === "string" && s.length >= 32;

/**
 * Server-only signing key for new tokens. Refuses missing or short
 * dedicated secrets and never falls back to BETTER_AUTH_SECRET: a
 * present-but-short canonical secret fails closed instead of silently
 * signing with a different key than the operator configured.
 */
export function bookingSigningSecret(env: Env = process.env): string {
  const s = env["BOOKING_SIGNING_SECRET"] || env["BOOKING_TOKEN_SECRET"];
  if (!usable(s)) throw new Error("BOOKING_SIGNING_SECRET missing or too short");
  return s;
}

/** Verification candidates from the environment; never throws. */
export function bookingTokenSecrets(env: Env = process.env): BookingTokenSecrets {
  const signing = env["BOOKING_SIGNING_SECRET"];
  const token = env["BOOKING_TOKEN_SECRET"];
  const auth = env["BETTER_AUTH_SECRET"];
  const dedicated = usable(signing) ? signing : !signing && usable(token) ? token : null;
  const dedicatedCandidates = [...new Set([signing, token].filter(usable))];
  const legacy = [...new Set([signing, token, auth].filter(usable))];
  return { dedicated, dedicatedCandidates, legacy };
}

const mac = (version: "v2" | "v3", secret: string, id: string, action: Action, exp: number) =>
  createHmac("sha256", secret).update(`booking:${version}:${id}:${action}:${exp}`).digest("hex");

/** Signs a v3 token. Callers pass the dedicated secret from bookingSigningSecret(). */
export function signBookingToken(secret: string, id: string, action: Action, nowSec = Math.floor(Date.now() / 1000)): string {
  if (!usable(secret)) throw new Error("BOOKING_SIGNING_SECRET missing or too short");
  const exp = nowSec + BOOKING_TOKEN_TTL_SECONDS;
  return `v3.${exp}.${mac("v3", secret, id, action, exp)}`;
}

function macMatches(version: "v2" | "v3", secret: string, id: string, action: Action, exp: number, givenHex: string): boolean {
  const expected = Buffer.from(mac(version, secret, id, action, exp));
  const given = Buffer.from(givenHex);
  return expected.length === given.length && timingSafeEqual(expected, given);
}

/**
 * Verifies a booking token. A bare secret string is treated as the
 * dedicated secret (it may verify both v3 and its own legacy tokens).
 * Tokens are accepted only inside their expiry, and never with an
 * expiry further out than one TTL plus clock skew, so a legacy
 * candidate cannot mint a far-future legacy token that outlives the
 * migration window.
 */
export function checkBookingToken(
  secrets: string | BookingTokenSecrets,
  id: string,
  action: Action,
  token: string,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  const { dedicatedCandidates, legacy } =
    typeof secrets === "string"
      ? { dedicatedCandidates: usable(secrets) ? [secrets] : [], legacy: usable(secrets) ? [secrets] : [] }
      : secrets;
  const v3 = /^v3\.(\d{1,12})\.([0-9a-f]{64})$/.exec(token ?? "");
  const legacyToken = v3 ? null : /^(\d{1,12})\.([0-9a-f]{64})$/.exec(token ?? "");
  const m = v3 ?? legacyToken;
  if (!m) return false;
  const exp = Number(m[1]);
  if (exp < nowSec || exp > nowSec + BOOKING_TOKEN_TTL_SECONDS + MAX_CLOCK_SKEW_SECONDS) return false;
  // Evaluate every candidate so timing does not reveal which one matched.
  let ok = false;
  if (v3) {
    for (const candidate of dedicatedCandidates) ok = macMatches("v3", candidate, id, action, exp, m[2]!) || ok;
    return ok;
  }
  for (const candidate of legacy) ok = macMatches("v2", candidate, id, action, exp, m[2]!) || ok;
  return ok;
}
