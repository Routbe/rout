/**
 * Sign-in code format: 8 characters of Crockford Base32, shown as
 * `XXXX-XXXX` in the mail (HTML, subject and plain-text part alike).
 *
 * 8 × 5 bits = 40 bits of entropy, against ~19.9 for the 6-digit code
 * this replaces — with the same 5-wrong-tries burn and per-mailbox
 * lockout, guessing is no longer a realistic path. The Crockford
 * alphabet excludes I, L, O and U, so nothing on screen can be misread;
 * input is forgiving anyway (case-insensitive, hyphen optional, the
 * classic aliases O→0 and I/L→1 accepted).
 *
 * Pure module: shared by the issuer (server), the redeem endpoint
 * (server) and the sign-in form (client), so all three agree on what
 * a code is. Generation itself stays server-side
 * (`login-code.server.ts`); this file only defines the shape.
 */

export const LOGIN_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const LOGIN_CODE_LENGTH = 8;

const CODE_RE = /^[0-9A-HJKMNP-TV-Z]{8}$/;
/** Codes issued before the Crockford switch; they expire within 15 minutes. */
const LEGACY_CODE_RE = /^[0-9]{6}$/;

/**
 * Canonical form of what the member typed, or null when it cannot be a
 * code. Accepts the displayed `XXXX-XXXX`, bare `XXXXXXXX`, lowercase,
 * spaces, and the Crockford aliases. A legacy 6-digit code still
 * normalizes to itself so in-flight mail keeps working during rollout;
 * shape acceptance cannot match a newly issued 8-character code because
 * verification compares hashes, not shapes.
 */
export function normalizeLoginCode(input: string): string | null {
  const cleaned = input
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replaceAll("O", "0")
    .replaceAll("I", "1")
    .replaceAll("L", "1");
  if (CODE_RE.test(cleaned) || LEGACY_CODE_RE.test(cleaned)) return cleaned;
  return null;
}

/** Display form for mail and UI: `XXXX-XXXX` (legacy codes stay bare). */
export function formatLoginCode(code: string): string {
  return CODE_RE.test(code) ? `${code.slice(0, 4)}-${code.slice(4)}` : code;
}

/**
 * What the sign-in form keeps while typing: alphabet characters and the
 * grouping hyphen only, uppercased, capped at the display length.
 */
export function sanitizeLoginCodeInput(input: string): string {
  const cleaned = input
    .toUpperCase()
    .replace(/[^0-9A-Z-]/g, "")
    .slice(0, LOGIN_CODE_LENGTH + 1);
  return cleaned;
}

/** True when the typed value is a complete code worth submitting. */
export function isCompleteLoginCode(input: string): boolean {
  return normalizeLoginCode(input) !== null;
}

/**
 * db/0338 gate probe: `rout_stateless_otp_verify` is called with a
 * Crockford-shaped code under a key that cannot hold a stored code.
 * A pre-0338 database refuses the shape itself ("wrong"); a 0338
 * database accepts the shape and reports the absent code
 * ("missing"). Anything else — error, unknown outcome — is not
 * proof of 0338, so issuance must stay on the legacy shape the old
 * function accepts instead of mailing a code it will always refuse.
 */
export function crockfordSupportedByProbeOutcome(outcome: unknown): boolean {
  return outcome === "missing";
}
