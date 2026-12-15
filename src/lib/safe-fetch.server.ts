/**
 * Ophalen van externe pagina's zonder interne netwerken te raken (SSRF).
 * - blokkeert loopback, privé, link-local, CGNAT, multicast en IPv6 ULA/link-local
 * - lost de naam op via DNS-over-HTTPS en controleert elk antwoord
 * - volgt max. 3 redirects handmatig en controleert elke nieuwe host opnieuw
 *
 * `resolvePublicHost` returns the validated address set itself; the
 * central pinned egress guard (security/ssrf-guard.server.ts) connects
 * only to that set, closing the DNS-rebinding TOCTOU between check and
 * connect. `assertPublicHost` alone cannot, because a later fetch
 * resolves again — it is a persist-time shape check, not a fetch path.
 */

function ipv4Blocked(ip: string): boolean {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  // Reject non-canonical spellings ("010.0.0.1") that other parsers read as octal.
  if (p.some((n, i) => String(n) !== ip.split(".")[i])) return true;
  const [a, b, c] = p as [number, number, number, number];
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  );
}

/** Expand an IPv6 literal to eight 16-bit groups; null when malformed. */
function ipv6Groups(ip: string): number[] | null {
  let v = ip.toLowerCase().replace(/^\[|\]$/g, "");
  const mapped = /:(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (mapped?.[1]) {
    const p = mapped[1].split(".").map(Number);
    if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    v = `${v.slice(0, -mapped[1].length)}${(((p[0] ?? 0) << 8) | (p[1] ?? 0)).toString(16)}:${(((p[2] ?? 0) << 8) | (p[3] ?? 0)).toString(16)}`;
  }
  const halves = v.split("::");
  if (halves.length > 2) return null;
  const parse = (s: string): number[] | null => {
    if (!s) return [];
    const groups = s.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
    return groups.some((g) => Number.isNaN(g)) ? null : groups;
  };
  const left = parse(halves[0] ?? "");
  const right = halves.length === 2 ? parse(halves[1] ?? "") : [];
  if (!left || !right) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  if (left.length + right.length > 7) return null;
  return [...left, ...Array.from({ length: 8 - left.length - right.length }, () => 0), ...right];
}

function ipv6Blocked(ip: string): boolean {
  const g = ipv6Groups(ip);
  if (!g) return true;
  const [a, b, c, d] = g as [number, number, number, number, ...number[]];
  const embeddedV4 = (hi: number, lo: number) =>
    ipv4Blocked(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  if (g.every((x) => x === 0)) return true; // :: unspecified
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1 loopback
  // IPv4-mapped ::ffff:a.b.c.d and NAT64 64:ff9b::a.b.c.d reach the embedded v4.
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff)
    return embeddedV4(g[6] ?? 0, g[7] ?? 0);
  // IPv4-translated ::ffff:0:a.b.c.d (SIIT, ::ffff:0:0/96) reaches the v4 too.
  if (g.slice(0, 4).every((x) => x === 0) && g[4] === 0xffff && g[5] === 0)
    return embeddedV4(g[6] ?? 0, g[7] ?? 0);
  if (a === 0x0064 && b === 0xff9b && c === 0 && d === 0) return embeddedV4(g[6] ?? 0, g[7] ?? 0);
  if (a === 0x0064 && b === 0xff9b && c === 0x0001) return true; // local-use NAT64
  if (a === 0x0100 && b === 0 && c === 0 && d === 0) return true; // 100::/64 discard-only
  if (a === 0x2001 && b === 0x0000) return true; // Teredo embeds an IPv4 endpoint
  if (a === 0x2001 && b === 0x0002) return true; // benchmarking
  if (a === 0x2001 && b === 0x0db8) return true; // documentation
  if (a === 0x2001 && (b & 0xfff0) === 0x0010) return true; // ORCHID (deprecated)
  if (a === 0x2001 && (b & 0xfff0) === 0x0020) return true; // ORCHIDv2
  if (a === 0x2002) return embeddedV4(b, c); // 6to4 embeds an IPv4 endpoint
  if ((a & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
  if ((a & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((a & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
  if ((a & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (a === 0x5f00) return true; // SRv6 SIDs
  if (a === 0x3fff && b < 0x1000) return true; // 3fff::/20 documentation
  // Global unicast is 2000::/3 only. Everything else that reached here
  // (::a.b.c.d IPv4-compatible, 4000::/3 and the other reserved blocks)
  // is not a public destination, whatever a translating stack might do
  // with the embedded or reserved form.
  if ((a & 0xe000) !== 0x2000) return true;
  return false;
}

export function ipBlocked(ip: string): boolean {
  return ip.includes(":") ? ipv6Blocked(ip) : ipv4Blocked(ip);
}

export type ResolvedAddress = { address: string; family: 4 | 6 };

/**
 * One DoH query. Null means the query itself failed (transport, HTTP or
 * DNS error status) as opposed to succeeding with zero records: the
 * caller must fail closed on null, because a fetch that resolves again
 * could still receive the family whose check never completed.
 */
async function resolve(
  host: string,
  type: "A" | "AAAA",
  signal?: AbortSignal,
): Promise<string[] | null> {
  try {
    const r = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`,
      { headers: { accept: "application/dns-json" }, signal: signal ?? AbortSignal.timeout(3000) },
    );
    if (!r.ok) return null;
    const j = (await r.json()) as {
      Status?: number;
      Answer?: { type: number; data: string }[];
    };
    if (j.Status !== 0) return null;
    const want = type === "A" ? 1 : 28;
    return (j.Answer ?? []).filter((x) => x.type === want).map((x) => x.data);
  } catch {
    return null;
  }
}

/**
 * Resolve a host and validate EVERY answer. Returns the deduplicated
 * public address set, or null (fail-closed) when the host is malformed,
 * either address family could not be checked, no address exists, or any
 * answer is private/reserved — a single blocked answer poisons the set,
 * because a connecting client might pick exactly that one.
 */
export async function resolvePublicHost(
  hostname: string,
  signal?: AbortSignal,
): Promise<ResolvedAddress[] | null> {
  const host = hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  if (!host || host === "localhost" || /\.(local|internal|localhost|lan|home|arpa)$/.test(host))
    return null;
  if (/^\d+$/.test(host) || /^0x/i.test(host)) return null; // decimale/hex IP-trucs
  if (/^[\d.]+$/.test(host) || host.includes(":")) {
    if (ipBlocked(host)) return null;
    return [{ address: host, family: host.includes(":") ? 6 : 4 }];
  }
  if (!/^[a-z0-9.-]+$/.test(host) || host.includes("..")) return null;
  const [a, aaaa] = await Promise.all([resolve(host, "A", signal), resolve(host, "AAAA", signal)]);
  if (a === null || aaaa === null) return null;
  const addresses: ResolvedAddress[] = [
    ...a.map((address) => ({ address, family: 4 as const })),
    ...aaaa.map((address) => ({ address, family: 6 as const })),
  ];
  if (addresses.length === 0) return null;
  if (
    addresses.some(
      ({ address, family }) => (family === 4) === address.includes(":") || ipBlocked(address),
    )
  )
    return null;
  return [...new Map(addresses.map((x) => [x.address.toLowerCase(), x])).values()];
}

export async function assertPublicHost(hostname: string, signal?: AbortSignal): Promise<boolean> {
  return (await resolvePublicHost(hostname, signal)) !== null;
}

/** HTTPS-only outbound boundary; redirects must be refused by the caller. */
export async function validateOutboundUrl(raw: string | URL, signal?: AbortSignal): Promise<URL> {
  let url: URL;
  try { url = new URL(raw); } catch { throw Object.assign(new Error("Invalid outbound URL"), { status: 400 }); }
  if (url.protocol !== "https:" || url.username || url.password || (url.port && url.port !== "443") || !(await assertPublicHost(url.hostname, signal))) {
    throw Object.assign(new Error("Unsafe outbound destination"), { status: 400 });
  }
  return url;
}

/**
 * HTTPS:443-only pinned fetch with bounded, revalidated redirects.
 * Delegates to the central egress guard (dynamic import: the guard
 * imports resolvePublicHost from here). Null = refused destination,
 * oversized body or network failure; http and non-443 ports never fetch.
 */
export async function safePublicFetch(
  url: URL,
  init: { headers?: Record<string, string> } = {},
): Promise<Response | null> {
  try {
    const { pinnedOutboundFetch } = await import("./security/ssrf-guard.server");
    return await pinnedOutboundFetch(
      url.toString(),
      { method: "GET", headers: init.headers },
      { timeoutMs: 8000, maxBytes: 1024 * 1024, maxRedirects: 3 },
    );
  } catch {
    return null;
  }
}
