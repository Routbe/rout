/**
 * Misbruikbescherming voor publieke HTTP-endpoints.
 *
 * Per worker-instantie een schuivend venster per IP + endpoint. Het houdt
 * scrapers, botspam en per ongeluk doorgeslagen clients tegen zonder externe
 * afhankelijkheid; het is bewust geen vervanging voor de auth-controles in de
 * handlers zelf.
 */
import { enforceRateLimit, RateLimitError } from "@/shared/platform/rate-limit.server";
import { clientIp } from "@/shared/platform/client-ip";

/** Edge-verified client IP (trusted-proxy rule in `@/lib/client-ip`). */
export { clientIp } from "@/shared/platform/client-ip";

/**
 * Geeft een 429-Response terug zodra het venster vol is, anders `null` zodat de
 * handler gewoon doorgaat.
 */
export function guardRequest(
  request: Request,
  endpoint: string,
  limit: number,
  windowMs: number,
): Response | null {
  try {
    enforceRateLimit(`http:${endpoint}:${clientIp(request)}`, limit, windowMs);
    return null;
  } catch (error) {
    const retryAfter = error instanceof RateLimitError ? error.retryAfterSeconds : 60;
    return new Response("Too many requests", {
      status: 429,
      headers: { "retry-after": String(retryAfter), "cache-control": "no-store" },
    });
  }
}
