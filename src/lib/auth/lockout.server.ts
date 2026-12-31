import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { sql } from "@/shared/platform/neon";

/**
 * Hard per-account lockout for guessable codes (db/0335): TOTP, SMS OTP,
 * backup codes and the e-mail login code.
 *
 * The gateway reserves one of 5 attempts in Postgres BEFORE the code
 * reaches the verifier (`reserve`), then records the outcome
 * (`failure` / `success` / `release`). Reserving first is what makes
 * the budget race-proof: parallel guesses serialise on the lockout
 * row, exactly 5 reach the verifier, the 5th failure invalidates the
 * challenge and starts an exponential cooldown (60 s doubling, cap
 * 3600 s) that a fresh challenge cannot reset.
 *
 * Zero-IP: nothing here reads, stores or logs a client address. The
 * subject is the Better Auth user id (or the mailbox SHA-256 for mail
 * codes); the challenge is referenced only by Better Auth's stored
 * verification identifier, itself a SHA-256. The ephemeral sketch
 * layer in the gateway is the only place an address is touched, in
 * RAM, through the daily-rotating keyed HMAC.
 *
 * Rollout bridge, stated plainly: if db/0335 has not been applied yet
 * (SQLSTATE 42883/42P01) the reserve degrades to Better Auth's own
 * caps (per-challenge 5, account lockout configured in
 * better-auth.server.ts) and warns once. Every other database error
 * fails closed: an unjudged code never reaches the verifier.
 */

export type LockoutFactor = "totp" | "backup" | "otp" | "mail";

export type LockoutResult = {
  allowed: boolean;
  locked: boolean;
  retryAfter: number;
  /** True only in the pre-0335 degraded mode described above. */
  degraded?: boolean;
  reason?: string;
};

/** Verify endpoints whose code guesses burn the per-account budget. */
export const LOCKOUT_PATHS: Readonly<Record<string, LockoutFactor>> = {
  "/two-factor/verify-totp": "totp",
  "/two-factor/verify-otp": "otp",
  "/two-factor/verify-backup-code": "backup",
};

export type LockoutContext = {
  factor: LockoutFactor;
  subject: string;
  /** Stored verification identifier (hash) of the live challenge. */
  challengeHash: string | null;
  /** Stored identifiers to delete when the budget burns out. */
  invalidateHashes: string[] | null;
};

const TWO_FACTOR_COOKIE = "__Host-better-auth.two_factor";

/** Better Auth stored verification identifier: base64url(sha256(id)), no pad. */
export function storedVerificationId(identifier: string): string {
  return createHash("sha256").update(identifier).digest("base64url");
}

/**
 * The pending-challenge identifier from the signed two_factor cookie,
 * or null. Signature is HMAC-SHA256 over the identifier, base64 —
 * the same shape Better Auth's getSignedCookie verifies; a forged
 * cookie resolves to nothing here and is refused there.
 */
export function challengeIdFromCookie(cookieHeader: string | null, secret: string): string | null {
  if (!cookieHeader || !secret) return null;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0 || part.slice(0, eq).trim() !== TWO_FACTOR_COOKIE) continue;
    let value: string;
    try {
      value = decodeURIComponent(part.slice(eq + 1).trim());
    } catch {
      return null;
    }
    const dot = value.lastIndexOf(".");
    if (dot < 1) return null;
    const identifier = value.slice(0, dot);
    const signature = value.slice(dot + 1);
    if (!/^2fa-[A-Za-z0-9_-]+$/.test(identifier) || signature.length !== 44) return null;
    const expected = createHmac("sha256", secret).update(identifier).digest();
    let presented: Buffer;
    try {
      presented = Buffer.from(signature, "base64");
    } catch {
      return null;
    }
    if (presented.length !== expected.length || !timingSafeEqual(presented, expected)) return null;
    return identifier;
  }
  return null;
}

/**
 * Resolve the account behind the pending challenge, or null when the
 * cookie is absent/forged or the challenge already expired or burned.
 * The database function re-verifies this binding on reserve.
 */
export async function resolveChallengeContext(
  request: Request,
  factor: LockoutFactor,
  secret: string,
): Promise<LockoutContext | null> {
  const challengeId = challengeIdFromCookie(request.headers.get("cookie"), secret);
  if (!challengeId) return null;
  const challengeHash = storedVerificationId(challengeId);
  const rows = (await sql`
    select value as subject from neon_auth.verification
     where identifier = ${challengeHash} and "expiresAt" > now()
     limit 1`) as { subject: string }[];
  const subject = rows[0]?.subject;
  if (typeof subject !== "string" || !subject) return null;
  return {
    factor,
    subject,
    challengeHash,
    invalidateHashes: [
      challengeHash,
      storedVerificationId(`2fa-attempts-${challengeId}`),
      storedVerificationId(`2fa-otp-${challengeId}`),
    ],
  };
}

/** Session-bound verification (no pending challenge): subject is the session user. */
export function sessionContext(factor: LockoutFactor, subject: string): LockoutContext {
  return { factor, subject, challengeHash: null, invalidateHashes: null };
}

type LockoutRow = {
  allowed: boolean;
  locked: boolean;
  retry_after: number;
  reason?: string;
};

let degradedWarned = false;

async function callLockout(
  action: "reserve" | "failure" | "success" | "release",
  ctx: LockoutContext,
): Promise<LockoutResult> {
  try {
    const rows = (await sql`
      select public.rout_auth_lockout(
        ${action}, ${ctx.factor}, ${ctx.subject}, ${ctx.challengeHash},
        ${ctx.invalidateHashes}::text[]) as r`) as { r: LockoutRow }[];
    const r = rows[0]?.r;
    if (!r) throw new Error("lockout_empty_result");
    return {
      allowed: r.allowed,
      locked: r.locked,
      retryAfter: r.retry_after ?? 0,
      reason: r.reason,
    };
  } catch (err) {
    const code = (err as { code?: unknown })?.code;
    if (code === "42883" || code === "42P01") {
      // db/0335 not applied yet: Better Auth's own caps still apply.
      if (!degradedWarned) {
        degradedWarned = true;
        console.warn("[lockout] db/0335 not applied; degraded to Better Auth caps only");
      }
      return { allowed: true, locked: false, retryAfter: 0, degraded: true };
    }
    // Fail closed without logging subject, challenge or address.
    console.error("[lockout] database error; refusing pre-verifier", {
      action,
      factor: ctx.factor,
      code: typeof code === "string" ? code : "unknown",
    });
    return { allowed: false, locked: false, retryAfter: 60, reason: "lockout_unavailable" };
  }
}

export const reserveAttempt = (ctx: LockoutContext) => callLockout("reserve", ctx);
export const recordFailure = (ctx: LockoutContext) => callLockout("failure", ctx);
export const recordSuccess = (ctx: LockoutContext) => callLockout("success", ctx);
export const releaseAttempt = (ctx: LockoutContext) => callLockout("release", ctx);

/** Mail-code context: subject is the mailbox SHA-256, never the address. */
export function mailContext(mailboxHash: string): LockoutContext {
  return { factor: "mail", subject: mailboxHash, challengeHash: null, invalidateHashes: null };
}
