/**
 * Server-side sign-in throttle recording (db/0321).
 *
 * This used to be a browser RPC (`signin_guard_record`, auth: false): anyone
 * who knew a victim's e-mail address could compute the identity hash (the
 * salt is public) and either lock the victim out with repeated
 * `_success=false` calls or clear a real lockout with `_success=true`.
 * The browser path is gone; the definer now refuses a member session
 * (system-or-admin only) and the only writer is this module, after a
 * sign-in the server itself verified.
 *
 * Failures are deliberately not recorded from an unauthenticated claim:
 * the adaptive proof-of-work (`auth_pow_issue`, bits rise with scope/global
 * failure counts) and the fail-closed auth rate limit are the cost
 * mechanism for guessing. Recording unverified failures would hand back
 * the lockout-DoS this change removes.
 */
import { createHash } from "node:crypto";
import { sql, withDbContext } from "@/shared/platform/neon";

/** Same throttle key the ALTCHA hard-challenge check reads. */
const SALT = "rout:signin-guard:v1";

export function signinIdentityHash(email: string): string {
  return createHash("sha256").update(`${SALT}|${email.trim().toLowerCase()}`).digest("hex");
}

/**
 * Clear the throttle after a proven sign-in. Fail-open: a throttle write
 * must never turn a correct password into a failed sign-in.
 */
export async function recordSigninSuccess(email: string): Promise<void> {
  try {
    await withDbContext({ userId: null, workspaceId: null }, () =>
      sql`select public.signin_guard_record(${signinIdentityHash(email)}, true)`);
  } catch (error) {
    console.warn("[signin-guard] success clear skipped:", (error as Error)?.message);
  }
}
