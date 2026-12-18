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
 * - `x-real-ip`: Vercel's edge sets it; the single-sovereign Caddyfile
 *   does `header_up X-Real-IP {remote_host}`.
 * - `x-vercel-forwarded-for`: set by Vercel's edge; the Caddyfile strips
 *   any visitor-supplied copy (`header_up -X-Vercel-Forwarded-For`), so it
 *   cannot be spoofed on the self-host stack either.
 *
 * Self-host peer trust, stated plainly: header trust alone would let
 * anyone who can reach the app port mint buckets. The single-sovereign
 * topology publishes the app only on 127.0.0.1:3000/3001 behind a
 * host-network Caddy, and `sanitizeSelfhostForwardingHeaders` (wired in
 * src/server.ts, the one entry every handler passes through) deletes the
 * forwarding headers unless the transport peer is a trusted peer. The
 * peer comes from srvx's `ServerRequest.ip` (the socket remote address,
 * set by the node-server adapter; never a header). Unknown peer fails
 * closed.
 *
 * DNAT reality (do not "simplify" this back to loopback-only): a
 * 127.0.0.1 publish is NOT a loopback connection inside the container.
 * With daemon userland-proxy=false the publish is a DNAT rule and the
 * host-local source is masqueraded to the bridge gateway; with
 * userland-proxy (CI) docker-proxy connects from that same gateway. So
 * the peer the app sees for Caddy->backend traffic is the Docker bridge
 * gateway, never 127.0.0.1. Compose therefore pins each app network's
 * IPAM subnet+gateway and passes exactly loopback + that pinned gateway
 * as ROUT_TRUSTED_PEERS. Only loopback/private addresses may ever be
 * configured (a public entry is invalid config, refused at startup by
 * selfhost-policy and ignored here), so the allowlist cannot be widened
 * to an internet peer. Residual: a host-local process can still write
 * x-real-ip to the loopback publish and arrives via the same gateway;
 * host-local code already sits beside the secrets, so that is inside
 * the trust boundary, and nftables input-drop keeps every non-local
 * caller off 3000/3001.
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

/** Loopback only: 127.0.0.0/8, ::1, and the IPv4-mapped form of either. */
export function isLoopbackIp(ip: string): boolean {
  const bytes = parseIp(ip);
  if (!bytes) return false;
  if (bytes.length === 4) return bytes[0] === 127;
  if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return bytes[12] === 127;
  }
  return bytes.every((b, i) => (i === 15 ? b === 1 : b === 0));
}

/**
 * Loopback or private (RFC 1918 / RFC 6598 CGNAT excluded, ULA fc00::/7,
 * link-local fe80::/10 + 169.254/16). This is the only address class a
 * ROUT_TRUSTED_PEERS entry may ever name: the pinned Docker bridge
 * gateway is private, and a public entry can never become trusted.
 */
export function isLoopbackOrPrivateIp(ip: string): boolean {
  if (isLoopbackIp(ip)) return true;
  const bytes = parseIp(ip);
  if (!bytes) return false;
  if (bytes.length === 16 && bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return isLoopbackOrPrivateIp([...bytes.slice(12)].join("."));
  }
  if (bytes.length === 4) {
    const [a, b] = [bytes[0]!, bytes[1]!];
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  return (bytes[0]! & 0xfe) === 0xfc || (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80);
}

/**
 * Parse ROUT_TRUSTED_PEERS (comma-separated exact addresses). Returns the
 * canonical trusted set plus every entry that is malformed or public;
 * callers that validate config (selfhost-policy) refuse startup on any
 * invalid entry, and the request path simply never trusts them.
 */
export function parseTrustedPeers(raw: string | undefined): { peers: string[]; invalid: string[] } {
  const peers: string[] = [];
  const invalid: string[] = [];
  for (const part of (raw ?? "").split(",")) {
    const entry = part.trim();
    if (!entry) continue;
    const canonical = canonicalIp(entry);
    if (!canonical || !isLoopbackOrPrivateIp(canonical)) invalid.push(entry);
    else if (!peers.includes(canonical)) peers.push(canonical);
  }
  return { peers, invalid };
}

/**
 * Transport peer address from srvx's ServerRequest.ip. This is the socket
 * remote address stamped by the node-server adapter, not a header, so a
 * caller cannot write it. Null when the runtime does not supply one
 * (Vercel, unit tests) or it is malformed.
 */
export function peerIp(request: Request): string | null {
  const ip = (request as { ip?: unknown }).ip;
  return typeof ip === "string" ? canonicalIp(ip) : null;
}

/**
 * A peer may carry edge forwarding headers only when it is loopback or
 * the exact pinned bridge gateway named in ROUT_TRUSTED_PEERS (see the
 * DNAT note in the module doc). Anything else fails closed.
 */
export function isTrustedPeer(peer: string | null, env: Record<string, string | undefined> = process.env): boolean {
  if (!peer) return false;
  if (isLoopbackIp(peer)) return true;
  return parseTrustedPeers(env["ROUT_TRUSTED_PEERS"]).peers.includes(peer);
}

const FORWARDING_HEADERS = [
  "x-real-ip",
  "x-vercel-forwarded-for",
  "x-forwarded-for",
  "cf-connecting-ip",
] as const;

/**
 * Self-host gate for edge-header trust: only a trusted peer (loopback or
 * the pinned bridge gateway that DNAT/docker-proxy presents for the
 * host-network Caddy -> 127.0.0.1 publish) may carry forwarding headers
 * into the app. Any other peer, or an unknown peer, gets them deleted
 * before any handler, rate limit or session binding reads them, so a
 * direct-to-app request can never mint a bucket. Non-self-host (Vercel
 * edge) requests pass through unchanged.
 *
 * Deletion is in place first: `new Request(request, { headers })` is
 * not reliable across runtimes (undici/Bun variants silently keep the
 * original headers, and reconstruction drops srvx's `.ip` and can fail
 * on a streaming body). In-place delete preserves peer, body stream and
 * signal. Only when the headers object refuses mutation do we rebuild
 * from the URL with explicit method/headers/body and re-attach `.ip`.
 */
export function sanitizeSelfhostForwardingHeaders(
  request: Request,
  env: Record<string, string | undefined> = process.env,
): Request {
  if (env["SELFHOST_ENABLED"] !== "true") return request;
  if (isTrustedPeer(peerIp(request), env)) return request;
  // undici Headers methods throw on a foreign/proxied receiver (private
  // #headersList) as well as on immutable headers: any throw here means
  // "cannot prove clean in place", never "pass the headers through".
  const hasForwarding = () => {
    try {
      return FORWARDING_HEADERS.some((name) => request.headers.has(name));
    } catch {
      return true;
    }
  };
  if (!hasForwarding()) return request;
  try {
    for (const name of FORWARDING_HEADERS) request.headers.delete(name);
    if (!hasForwarding()) return request;
  } catch {
    // Immutable headers: fall through to reconstruction.
  }
  let headers: Headers;
  try {
    headers = new Headers(request.headers);
  } catch {
    headers = new Headers();
    try {
      request.headers.forEach((value, name) => headers.set(name, value));
    } catch {
      // Unreadable headers: rebuild headerless rather than forward a
      // spoofable x-real-ip (fail closed).
    }
  }
  for (const name of FORWARDING_HEADERS) headers.delete(name);
  const init: RequestInit & { duplex?: string } = {
    method: request.method,
    headers,
    redirect: request.redirect,
    signal: request.signal,
  };
  if (request.method !== "GET" && request.method !== "HEAD" && request.body) {
    init.body = request.body;
    init.duplex = "half";
  }
  const rebuilt = new Request(request.url, init) as Request & { ip?: string };
  const peer = peerIp(request);
  if (peer) rebuilt.ip = peer;
  return rebuilt;
}
