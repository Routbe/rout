/**
 * Sign-in session lifetime (S1, session-binding audit 2026-12-14; supersedes
 * the 90-day owner directive of 2026-11-17 for the rolling window):
 *
 * - idle window 7 days: a session that is not used for a week ends;
 * - sliding refresh after 1 hour of use, which is also the token-rotation
 *   cadence (session-token-adapter.ts), so a stolen cookie is rotated out
 *   from under the thief within the hour and reuse revokes the session;
 * - absolute cap 30 days from creation, enforced in the database
 *   (db/0306 as tightened by db/0331: immutable `absolute_expires_at` +
 *   clamp trigger on neon_auth.session) and again in the bridge, so
 *   neither the sliding refresh nor the step-up freshness reset of
 *   `createdAt` can extend a session past the cap.
 *
 * Better Auth applies expiresIn/updateAge/freshAge; after the cap the
 * member signs in again (passkey, so re-authentication is one tap).
 */
export const SESSION_MAX_AGE_SEC = 60 * 60 * 24 * 7;
export const SESSION_REFRESH_AFTER_SEC = 60 * 60;
/** Absolute cap from session creation, regardless of activity. */
export const SESSION_ABSOLUTE_MAX_AGE_SEC = 60 * 60 * 24 * 30;
/** Better Auth `freshAge`: sensitive auth operations need a session this young. */
export const SESSION_FRESH_AGE_SEC = 60 * 60;
/** Explicit 2FA trusted-device lifetime (audit S3; was the plugin default). */
export const TRUST_DEVICE_MAX_AGE_SEC = 60 * 60 * 24 * 30;

/** The latest expiry a session created at `createdAtMs` may ever reach. */
export function sessionAbsoluteExpiryMs(createdAtMs: number): number {
  return createdAtMs + SESSION_ABSOLUTE_MAX_AGE_SEC * 1000;
}

/** Clamps a proposed (sliding) expiry to the absolute cap. */
export function clampSessionExpiryMs(createdAtMs: number, proposedExpiresAtMs: number): number {
  return Math.min(proposedExpiresAtMs, sessionAbsoluteExpiryMs(createdAtMs));
}

/** True when a session created at `createdAtMs` is past its absolute cap. */
export function sessionPastAbsoluteCap(createdAtMs: number, nowMs: number): boolean {
  return nowMs >= sessionAbsoluteExpiryMs(createdAtMs);
}
