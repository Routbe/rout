/**
 * The one trusted-proxy client-IP rule for the whole app (Prio-1).
 *
 * Deployment reality: no Cloudflare sits in front of ROUT in either
 * deployment, so `cf-connecting-ip` and `x-forwarded-for` are headers a
 * visitor can write themselves — trusting them mints a fresh rate-limit
 * bucket (or a victim's bucket) per request. They are never read here.
 *
 * Exactly two edge-set headers are trusted, because each deployment's edge
 * overwrites them with the connection's source address:
 * - `x-real-ip`: Vercel's edge sets it; the Fase 5 Caddyfile does
 *   `header_up X-Real-IP {remote_host}`.
 * - `x-vercel-forwarded-for`: set by Vercel's edge; the Caddyfile strips
 *   any visitor-supplied copy (`header_up -X-Vercel-Forwarded-For`), so it
 *   cannot be spoofed on the self-host stack either.
 *
 * Fail closed: no trusted header, a malformed value, a chain instead of a
 * single address, or the two headers disagreeing (spoof attempt or edge
 * misconfiguration) all yield `null` / the single shared `"unknown"`
 * bucket — never a fallback to a spoofable header and never a fresh
 * bucket per invented value. Addresses are returned canonicalised, so
 * textual variants of one address share one bucket.
 * Pure and browser-safe.
 */

export type HeaderGetter = { get(name: string): string | null };

/** Parse an IPv4 or IPv6 address to bytes; null when malformed. */
export function parseIp(ip: string): Uint8Array | null {
  const v = ip.trim().toLowerCase();
  if (v.includes(":")) return parseIpv6(v);
  const parts = v.split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    // No leading zeros: "010.0.0.1" is octal to some parsers, decimal to
    // others — an ambiguous identity is not an identity.
    if (!/^(0|[1-9]\d{0,2})$/.test(parts[i]!)) return null;
    const n = Number(parts[i]);
    if (n > 255) return null;
    out[i] = n;
  }
  return out;
}

function parseIpv6(v: string): Uint8Array | null {
  // Zone ids are interface-local, never a client identity.
  if (v.includes("%")) return null;
  // Embedded IPv4 tail ("::ffff:203.0.113.7"): expand to two groups first.
  if (v.includes(".")) {
    const cut = v.lastIndexOf(":");
    if (cut < 0) return null;
    const v4 = parseIp(v.slice(cut + 1));
    if (!v4) return null;
    const hi = ((v4[0]! << 8) | v4[1]!).toString(16);
    const lo = ((v4[2]! << 8) | v4[3]!).toString(16);
    v = `${v.slice(0, cut)}:${hi}:${lo}`;
  }
  const halves = v.split("::");
  if (halves.length > 2) return null;
  const parseGroups = (s: string): number[] | null => {
    if (s === "") return [];
    const groups: number[] = [];
    for (const g of s.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      groups.push(parseInt(g, 16));
    }
    return groups;
  };
  const head = parseGroups(halves[0]!);
  const tail = halves.length === 2 ? parseGroups(halves[1]!) : [];
  if (!head || !tail) return null;
  let groups: number[];
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...new Array<number>(missing).fill(0), ...tail];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    out[i * 2] = g >> 8;
    out[i * 2 + 1] = g & 0xff;
  });
  return out;
}

/** Canonical text form of parsed address bytes (RFC 5952 for IPv6). */
export function formatIp(bytes: Uint8Array): string {
  if (bytes.length === 4) return [...bytes].join(".");
  // IPv4-mapped IPv6 is the IPv4 client; one identity, one bucket.
  if (
    bytes.length === 16 &&
    bytes.slice(0, 10).every((b) => b === 0) &&
    bytes[10] === 0xff &&
    bytes[11] === 0xff
  ) {
    return [...bytes.slice(12)].join(".");
  }
  const groups = Array.from({ length: 8 }, (_, i) => (bytes[i * 2]! << 8) | bytes[i * 2 + 1]!);
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

/** Canonical form of one address, or null when malformed. */
export function canonicalIp(ip: string): string | null {
  const parsed = parseIp(ip);
  return parsed ? formatIp(parsed) : null;
}

/**
 * The edge-verified client address, or null when no trusted edge header
 * carries a single well-formed address. See the module doc for the rule.
 */
export function trustedClientIp(
  headers: HeaderGetter,
  env: Record<string, string | undefined> = process.env,
): string | null {
  const candidates: string[] = [];
  // On self-host the only trusted edge is Caddy (x-real-ip). The Vercel
  // header is stripped there, but ignoring it outright keeps a direct-to-app
  // request from minting rate-limit buckets if Caddy is ever bypassed.
  const names = env["SELFHOST_ENABLED"] === "true" ? ["x-real-ip"] : ["x-real-ip", "x-vercel-forwarded-for"];
  for (const name of names) {
    const raw = headers.get(name)?.trim() ?? "";
    if (!raw) continue;
    // A chain is not an edge-set single address; refuse, never pick a hop.
    const canonical = raw.includes(",") ? null : canonicalIp(raw);
    if (!canonical) return null;
    candidates.push(canonical);
  }
  if (candidates.length === 0) return null;
  // Both edges headers present but disagreeing: spoofing or a broken edge
  // config. Fail closed instead of guessing which one to believe.
  if (candidates.some((c) => c !== candidates[0])) return null;
  return candidates[0]!;
}

/** Client IP for rate-limit buckets: the trusted address or `"unknown"`. */
export function clientIp(request: Request): string {
  return trustedClientIp(request.headers) ?? "unknown";
}

/** Same rule for callers holding a header getter (server functions). */
export function clientIpFromHeader(header: (name: string) => string | null | undefined): string {
  return trustedClientIp({ get: (name) => header(name) ?? null }) ?? "unknown";
}
