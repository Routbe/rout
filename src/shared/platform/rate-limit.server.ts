/**
 * Ad-hoc rate limiting for privileged admin endpoints, on the same
 * volatile Count-Min Sketches as every other limit
 * (rate-limit-sketch.server.ts): the key (often endpoint + user id, or
 * endpoint + client IP) is folded through a daily-rotating keyed HMAC
 * and never stored, not even as a Map key in RAM.
 */
import { sketchFixedHit } from "@/shared/platform/rate-limit-sketch.server";


export class RateLimitError extends Error {
  readonly retryAfterSeconds: number;
  constructor(retryAfterSeconds: number) {
    super(`RATE_LIMITED: too many requests — wait ${retryAfterSeconds}s before trying again.`);
    this.name = "RateLimitError";
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/**
 * Throws {@link RateLimitError} once `limit` calls happened inside `windowMs`
 * for the same key (usually `<endpoint>:<userId>`).
 */
export function enforceRateLimit(key: string, limit: number, windowMs: number): void {
  const result = sketchFixedHit("enforce", key, limit, windowMs);
  if (!result.ok) throw new RateLimitError(result.retryAfter);
}

/** True when the same key has not been seen inside the window (throttled logging). */
export function shouldSample(key: string, windowMs: number): boolean {
  return sketchFixedHit("sample", key, 1, windowMs).ok;
}
