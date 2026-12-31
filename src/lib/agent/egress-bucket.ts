/**
 * Egress buckets for the anonymous agent lane (6B phase 1).
 *
 * HTTP-only agents (ChatGPT/Claude/Grok connectors) arrive from shared
 * provider egress: a per-IP quota would be one budget for every user of that
 * provider. Networks the operator recognises as AI-provider egress therefore
 * get their own, roomier bucket; every other network stays strict.
 *
 * Recognition is by source network only, never by user-agent (spoofable) and
 * never by a hardcoded range list in code (provider ranges change; a stale
 * list silently misclassifies). The operator supplies CIDRs through
 * ROUT_AGENT_PROVIDER_EGRESS_CIDRS; unset or invalid entries fail closed to
 * the strict "unknown" bucket. Pure and browser-safe.
 */

import { parseIp, trustedClientIp } from "@/shared/platform/client-ip";

export { parseIp };

export type EgressBucket = "unknown" | "provider";

export type Cidr = { base: Uint8Array; bits: number };

/** Parse one CIDR ("203.0.113.0/24", "2001:db8::/32"); null when malformed. Host bits are masked off. */
export function parseCidr(raw: string): Cidr | null {
  const [addr, prefix, ...rest] = raw.trim().split("/");
  if (!addr || prefix === undefined || rest.length > 0 || !/^\d{1,3}$/.test(prefix)) return null;
  const base = parseIp(addr);
  if (!base) return null;
  const bits = Number(prefix);
  if (bits > base.length * 8) return null;
  for (let i = 0; i < base.length; i++) {
    const keep = Math.min(8, Math.max(0, bits - i * 8));
    base[i] = base[i]! & (keep === 0 ? 0 : (0xff << (8 - keep)) & 0xff);
  }
  return { base, bits };
}

/** Comma/whitespace separated CIDR list from the environment; invalid entries are dropped (fail closed). */
export function parseCidrList(raw: string | undefined | null): Cidr[] {
  if (!raw) return [];
  return raw
    .split(/[\s,]+/)
    .filter(Boolean)
    .map(parseCidr)
    .filter((c): c is Cidr => c !== null);
}

export function ipInCidr(ip: Uint8Array, cidr: Cidr): boolean {
  if (ip.length !== cidr.base.length) return false;
  const fullBytes = Math.floor(cidr.bits / 8);
  for (let i = 0; i < fullBytes; i++) if (ip[i] !== cidr.base[i]) return false;
  const rest = cidr.bits % 8;
  if (rest === 0) return true;
  const mask = (0xff << (8 - rest)) & 0xff;
  return (ip[fullBytes]! & mask) === (cidr.base[fullBytes]! & mask);
}

/**
 * The only client address the agent lane trusts for egress classification,
 * quota buckets, velocity and idempotency scope: the shared trusted-proxy
 * rule in `@/lib/client-ip` (edge-set `x-real-ip` / `x-vercel-forwarded-for`
 * only; `cf-connecting-ip` and `x-forwarded-for` are visitor-writable in
 * both deployments). Missing or malformed falls closed to "unknown"
 * (strict bucket).
 */
export function verifiedEdgeIp(headers: { get(name: string): string | null }): string {
  return trustedClientIp(headers) ?? "unknown";
}

/** "provider" only when the source IP falls in an operator-configured provider range. */
export function classifyEgress(ip: string, providerCidrs: readonly Cidr[]): EgressBucket {
  const parsed = parseIp(ip);
  if (!parsed) return "unknown";
  return providerCidrs.some((c) => ipInCidr(parsed, c)) ? "provider" : "unknown";
}
