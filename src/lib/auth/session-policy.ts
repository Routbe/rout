/**
 * Sign-in session lifetime (owner directive 2026-11-17, absolute cap M6):
 * a session slides (every request on a session older than 24 hours pushes
 * its end forward), but never past 90 days after it was created. Better
 * Auth applies expiresIn/updateAge; the absolute cap is enforced in the
 * database (db/0307: immutable `absolute_expires_at` + clamp trigger on
 * neon_auth.session), so neither the sliding refresh nor the step-up
 * freshness reset of `createdAt` can extend a session beyond the cap.
 * After the cap the member signs in again.
 */
export const SESSION_MAX_AGE_SEC = 60 * 60 * 24 * 90;
export const SESSION_REFRESH_AFTER_SEC = 60 * 60 * 24;
/** Absolute cap from session creation, regardless of activity. */
export const SESSION_ABSOLUTE_MAX_AGE_SEC = 60 * 60 * 24 * 90;

/** The latest expiry a session created at `createdAtMs` may ever reach. */
export function sessionAbsoluteExpiryMs(createdAtMs: number): number {
  return createdAtMs + SESSION_ABSOLUTE_MAX_AGE_SEC * 1000;
}

/** Clamps a proposed (sliding) expiry to the absolute cap. */
export function clampSessionExpiryMs(createdAtMs: number, proposedExpiresAtMs: number): number {
  return Math.min(proposedExpiresAtMs, sessionAbsoluteExpiryMs(createdAtMs));
}
