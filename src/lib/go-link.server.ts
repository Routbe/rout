import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * Versioned HMAC for signed /go links and referral invite proofs.
 *
 * Signing uses exactly one dedicated secret, `GO_LINK_SECRET` (32+ chars).
 * There is deliberately no fallback: `APP_SESSION_SECRET`,
 * `BETTER_AUTH_SECRET` and `DATABASE_URL` must never sign or verify these
 * values, so a leak or rotation of any of those can neither forge a /go
 * link nor be widened by one. Signing fails closed (throws) when the
 * dedicated secret is missing or short; verification fails closed
 * (returns false) instead of trusting anything.
 *
 * Formats:
 * - `v2.<32-char base64url>` — current. Signed and verified only under
 *   `GO_LINK_SECRET`.
 * - `<32-char base64url>` — legacy, minted before versioning. Verify-only,
 *   and only until the explicit sunset below. The legacy key is
 *   `GO_LINK_SECRET_PREVIOUS` when set (rotation: move the old
 *   `GO_LINK_SECRET` value there and put a fresh value in
 *   `GO_LINK_SECRET`), otherwise `GO_LINK_SECRET` itself (not yet
 *   rotated, so links minted under it keep verifying). An untagged
 *   signature never verifies under the new secret once a previous secret
 *   is configured.
 *
 * Legacy links that were minted under a fallback secret (only possible
 * while `GO_LINK_SECRET` was unset) intentionally stop verifying: they
 * fall back to the /go confirmation page, never to auto-redirect.
 *
 * Sunset: after this instant legacy signatures no longer verify, even if
 * `GO_LINK_SECRET_PREVIOUS` is still set. Remove that variable then; old
 * printed QR codes keep landing on the confirmation page. Extending the
 * window means changing this constant in a reviewed PR, never an env var.
 */
export const GO_LINK_LEGACY_SUNSET = "2027-12-23T00:00:00.000Z";
const LEGACY_SUNSET_MS = Date.parse(GO_LINK_LEGACY_SUNSET);
const SIG_RE = /^[A-Za-z0-9_-]{32}$/;

type Env = Record<string, string | undefined>;

function currentSecret(env: Env): string | null {
  const value = env["GO_LINK_SECRET"];
  return value && value.length >= 32 ? value : null;
}

function legacySecret(env: Env): string | null {
  // The previous secret is verify-only and sunset-bound, so it is accepted
  // exactly as it was when it signed the old links (no length floor that
  // could silently break them). Without it, the not-yet-rotated current
  // secret is the legacy key.
  const previous = env["GO_LINK_SECRET_PREVIOUS"];
  if (previous) return previous;
  const current = env["GO_LINK_SECRET"];
  return current ? current : null;
}

function mac(secret: string, payload: string): string {
  return createHmac("sha256", `rout-go:${secret}`).update(payload).digest("base64url").slice(0, 32);
}

function equal(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

export function signValueRaw(payload: string, env: Env = process.env): string {
  const secret = currentSecret(env);
  if (!secret) throw new Error("GO_LINK_SECRET ontbreekt of is te kort.");
  return `v2.${mac(secret, payload)}`;
}

export function verifyValueRaw(
  payload: string,
  presented: string | undefined,
  env: Env = process.env,
  now: Date = new Date(),
): boolean {
  if (!presented) return false;
  if (presented.startsWith("v2.")) {
    const sig = presented.slice(3);
    const secret = currentSecret(env);
    return Boolean(secret && SIG_RE.test(sig) && equal(mac(secret, payload), sig));
  }
  if (!SIG_RE.test(presented)) return false;
  if (now.getTime() >= LEGACY_SUNSET_MS) return false;
  const secret = legacySecret(env);
  return Boolean(secret && equal(mac(secret, payload), presented));
}

/**
 * Referral invite proof cookie. New proofs are `<handle>~<signature>`
 * (`~` is outside both the handle and signature charsets, so a handle
 * containing dots can never swallow the `v2.` tag). Legacy proofs minted
 * before versioning are `<handle>.<untagged signature>` and keep parsing
 * until the sunset. Returns null for anything malformed.
 */
export function formatInviteProof(handle: string, sig: string): string {
  return `${handle}~${sig}`;
}

const HANDLE_RE = /^[a-z0-9](?:[a-z0-9._-]{0,118}[a-z0-9])?$/;

export function parseInviteProof(proof: string): { handle: string; sig: string } | null {
  const match =
    /^(.+)~(v2\.[A-Za-z0-9_-]{32})$/.exec(proof) ?? /^(.+)\.([A-Za-z0-9_-]{32})$/.exec(proof);
  if (!match || !HANDLE_RE.test(match[1]!)) return null;
  return { handle: match[1]!, sig: match[2]! };
}
