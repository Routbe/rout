/**
 * Hard shield for /api/readyz (zero-Vercel P1b follow-up).
 *
 * Readiness answers database reachability, the code schema level and
 * draining state. That is an internal oracle: on Vercel there is no Caddy
 * in front to refuse the path, so the route itself must never answer an
 * unauthenticated public caller. Two, and only two, ways in:
 *
 * 1. `READYZ_TOKEN` is set (>= 32 chars): a matching
 *    `Authorization: Bearer <token>` header is mandatory for every
 *    caller, private network or not. A configured-but-short token fails
 *    closed (503) instead of silently weakening the shield. The
 *    container healthcheck and the load balancer send this header.
 * 2. No token configured: only a self-hosted node
 *    (`SELFHOST_ENABLED=true`, app port unpublished, Caddy refusing the
 *    path publicly) may answer, and only when the trusted edge header
 *    carries a strict private/loopback/link-local address. On Vercel
 *    (no self-host flag) an unset token means nobody gets in — never a
 *    public unprotected probe.
 *
 * The private-address path relies on the same trusted-proxy rule as the
 * rest of the app (`trustedClientIp`): `x-real-ip` is overwritten by the
 * edge, chains and disagreements fail closed, and spoofable headers
 * (`x-forwarded-for`, `cf-connecting-ip`) are never read. When a token
 * is configured it replaces that network trust entirely, so a spoofed
 * header against a directly reachable app port gains nothing.
 */
import { parseIp, trustedClientIp } from "@/shared/platform/client-ip";

export const READYZ_TOKEN_MIN_LENGTH = 32;

/** Strict private, loopback or link-local address; nothing else. */
export function isPrivateOrLoopbackIp(ip: string): boolean {
  const bytes = parseIp(ip);
  if (!bytes) return false;
  if (bytes.length === 16) {
    // IPv4-mapped IPv6 is the IPv4 client; judge it by the IPv4 rules.
    if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
      return isPrivateOrLoopbackIp([...bytes.slice(12)].join("."));
    }
    if (bytes.every((b, i) => (i === 15 ? b === 1 : b === 0))) return true; // ::1
    if ((bytes[0]! & 0xfe) === 0xfc) return true; // fc00::/7 unique-local
    if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80) return true; // fe80::/10 link-local
    return false;
  }
  const [a, b] = [bytes[0]!, bytes[1]!];
  if (a === 127) return true; // loopback /8
  if (a === 10) return true; // RFC 1918
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 169 && b === 254) return true; // link-local
  return false;
}

async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

const deny = (status: number) =>
  new Response(status === 503 ? "Not configured" : "Unauthorized", {
    status,
    headers: { "cache-control": "no-store" },
  });

/** null = authorised; otherwise the Response to return (401/503, no detail). */
export async function readyzGuard(
  request: Request,
  env: Record<string, string | undefined> = process.env,
): Promise<Response | null> {
  const token = env["READYZ_TOKEN"]?.trim() ?? "";
  if (token) {
    if (token.length < READYZ_TOKEN_MIN_LENGTH) return deny(503);
    const provided = /^Bearer\s+(.+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]?.trim() ?? "";
    if (!provided) return deny(401);
    return equal(await digest(provided), await digest(token)) ? null : deny(401);
  }
  // No token: private/loopback on a self-hosted node only. Everywhere
  // else (Vercel included) readiness stays shut.
  if (env["SELFHOST_ENABLED"] !== "true") return deny(401);
  const ip = trustedClientIp(request.headers, env);
  return ip && isPrivateOrLoopbackIp(ip) ? null : deny(401);
}
