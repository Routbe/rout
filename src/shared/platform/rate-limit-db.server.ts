import { clientIp } from "@/shared/platform/client-ip";
import { sketchHit, sketchPeek } from "@/shared/platform/rate-limit-sketch.server";
import type { RateRule } from "@/shared/lib/rate-limit-rules";

/**
 * Rate limits are volatile Count-Min Sketches in process RAM
 * (rate-limit-sketch.server.ts): daily-rotating keyed HMAC, no subject
 * stored anywhere, nothing in Postgres or on disk. This module keeps
 * the historical import path and contract; the database counter it
 * used to call (db/64, db/0232) is removed by db/0334.
 *
 * An internal failure lets the request through with a warning unless
 * the caller opted into failClosed: a broken counter must never lock
 * everybody out of sign-in, and must never wave through paid or
 * public-submission abuse either.
 */

export async function sha256Hex(value: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function hitRateLimit(name: string, subject: string, rule: RateRule, options: { failClosed?: boolean } = {}) {
  try {
    return sketchHit(name, subject, rule);
  } catch (error) {
    console.warn(`[rate-limit] ${name} skipped:`, (error as Error)?.message);
    return options.failClosed ? { ok: false, retryAfter: rule.windowSec } : { ok: true, retryAfter: 0 };
  }
}

/** Approximate hits of one limit in the last `sinceSec` seconds, without counting a new one. */
export async function peekRateLimit(name: string, subject: string, sinceSec: number): Promise<number> {
  return sketchPeek(name, subject, sinceSec);
}

/** Edge-verified client IP (trusted-proxy rule in `@/lib/client-ip`). */
export { clientIp } from "@/shared/platform/client-ip";

/** Sliding-window guard for public HTTP endpoints; null = allowed. */
export async function guardShared(
  request: Request,
  name: string,
  rule: RateRule,
  options: { failClosed?: boolean } = {},
): Promise<Response | null> {
  const r = await hitRateLimit(name, clientIp(request), rule, options);
  if (r.ok) return null;
  const { tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
  return tooManyRequests(r.retryAfter);
}
