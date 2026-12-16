/**
 * EU DNS-over-HTTPS, RFC 8484 wire format — the only DoH path in ROUT.
 *
 * Resolvers, in order: DNS4EU (unfiltered.joindns4.eu, EU consortium)
 * and Quad9 (dns.quad9.net, Swiss nonprofit). No US resolver, no JSON
 * API: the wire format is what both endpoints speak, and it carries
 * the EDNS0 DO bit + AD flag that DNSSEC verification depends on.
 *
 * Fail-closed contract: a malformed/truncated response, a non-DNS
 * answer or an unreachable resolver never yields records. dohQuery
 * tries the next resolver and throws when all fail; callers decide
 * what a throw means (refuse, hold, or "unknown") — it never means
 * "no record". A decoded response is returned as-is, including
 * NXDOMAIN/SERVFAIL status and the AD bit, so DNSSEC-required
 * callers keep their exact semantics.
 */

export const EU_DOH_ENDPOINTS = [
  "https://unfiltered.joindns4.eu/dns-query",
  "https://dns.quad9.net:5053/dns-query",
] as const;

export type DohType = "A" | "AAAA" | "CNAME" | "TXT" | "SOA";
const TYPE_CODE: Record<DohType, number> = {
  A: 1,
  CNAME: 5,
  SOA: 6,
  TXT: 16,
  AAAA: 28,
};

export interface DohRecord {
  type: number;
  data: string;
}
export interface DohResult {
  /** DNS RCODE: 0 NOERROR, 3 NXDOMAIN, 2 SERVFAIL, ... */
  status: number;
  /** AD bit: resolver validated the DNSSEC chain. */
  ad: boolean;
  records: DohRecord[];
}

const NAME_RE = /^(?=.{1,253}$)(_?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*_?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i;

/** RFC 8484 query: RD set, one question, EDNS0 OPT with DO bit. */
export function encodeDohQuery(name: string, type: DohType): Uint8Array {
  const clean = name.replace(/\.$/, "").toLowerCase();
  if (!NAME_RE.test(clean)) throw new Error(`invalid DNS name: ${name}`);
  const labels = clean
    .split(".")
    .flatMap((l) => [l.length, ...Array.from(new TextEncoder().encode(l))]);
  const qtype = TYPE_CODE[type];
  return new Uint8Array([
    0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, // id 0, RD, qd=1, ar=1
    ...labels, 0, (qtype >> 8) & 0xff, qtype & 0xff, 0, 1,
    0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0, // OPT: udp 1232, DO set
  ]);
}

const b64url = (b: Uint8Array) =>
  btoa(String.fromCharCode(...b))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

/** Wire-format GET URL for one resolver (pinned-fetch callers use this). */
export function dohWireUrl(base: string, name: string, type: DohType): string {
  return `${base}?dns=${b64url(encodeDohQuery(name, type))}`;
}

function readName(bytes: Uint8Array, offset: number): { name: string; next: number } {
  const labels: string[] = [];
  let pos = offset;
  let next = -1;
  let jumps = 0;
  for (;;) {
    if (pos >= bytes.length) throw new Error("dns name out of bounds");
    const len = bytes[pos]!;
    if (len === 0) {
      if (next === -1) next = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= bytes.length) throw new Error("dns pointer out of bounds");
      const target = ((len & 0x3f) << 8) | bytes[pos + 1]!;
      if (next === -1) next = pos + 2;
      if (++jumps > 16 || target >= bytes.length) {
        throw new Error("dns compression loop");
      }
      pos = target;
      continue;
    }
    if (len > 63 || pos + 1 + len > bytes.length) {
      throw new Error("dns label out of bounds");
    }
    labels.push(new TextDecoder().decode(bytes.subarray(pos + 1, pos + 1 + len)));
    pos += 1 + len;
  }
  return { name: labels.join("."), next };
}

function recordData(bytes: Uint8Array, type: number, start: number, rdlen: number): string {
  const end = start + rdlen;
  if (type === 1 && rdlen === 4) return Array.from(bytes.subarray(start, end)).join(".");
  if (type === 28 && rdlen === 16) {
    const groups: string[] = [];
    for (let i = start; i < end; i += 2) {
      groups.push(((bytes[i]! << 8) | bytes[i + 1]!).toString(16));
    }
    return groups.join(":");
  }
  if (type === 5 || type === 6) return readName(bytes, start).name;
  if (type === 16) {
    let out = "";
    let pos = start;
    while (pos < end) {
      const len = bytes[pos]!;
      if (pos + 1 + len > end) throw new Error("dns TXT out of bounds");
      out += new TextDecoder().decode(bytes.subarray(pos + 1, pos + 1 + len));
      pos += 1 + len;
    }
    return out;
  }
  return "";
}

/** Strict wire decode. Throws on anything malformed or truncated. */
export function decodeDohResponse(bytes: Uint8Array): DohResult {
  if (bytes.length < 12) throw new Error("dns response too short");
  if ((bytes[2]! & 0x80) === 0) throw new Error("dns response QR bit unset");
  if ((bytes[2]! & 0x02) !== 0) throw new Error("dns response truncated");
  const status = bytes[3]! & 0x0f;
  const ad = (bytes[3]! & 0x20) !== 0;
  const qd = (bytes[4]! << 8) | bytes[5]!;
  const an = (bytes[6]! << 8) | bytes[7]!;
  let pos = 12;
  for (let i = 0; i < qd; i++) {
    pos = readName(bytes, pos).next + 4;
    if (pos > bytes.length) throw new Error("dns question out of bounds");
  }
  const records: DohRecord[] = [];
  for (let i = 0; i < an; i++) {
    pos = readName(bytes, pos).next;
    if (pos + 10 > bytes.length) throw new Error("dns answer out of bounds");
    const type = (bytes[pos]! << 8) | bytes[pos + 1]!;
    const rdlen = (bytes[pos + 8]! << 8) | bytes[pos + 9]!;
    const start = pos + 10;
    if (start + rdlen > bytes.length) throw new Error("dns rdata out of bounds");
    records.push({ type, data: recordData(bytes, type, start, rdlen) });
    pos = start + rdlen;
  }
  return { status, ad, records };
}

export interface DohQueryOptions {
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/**
 * Query the EU resolvers in order. Returns the first decoded
 * response (any RCODE); throws when every resolver fails.
 */
export async function dohQuery(
  name: string,
  type: DohType,
  opts: DohQueryOptions = {},
): Promise<DohResult> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeout = AbortSignal.timeout(opts.timeoutMs ?? 5000);
  const signal = opts.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;
  let lastError: unknown = null;
  for (const base of EU_DOH_ENDPOINTS) {
    try {
      const res = await fetchImpl(dohWireUrl(base, name, type), {
        headers: { accept: "application/dns-message" },
        redirect: "manual",
        signal,
      });
      if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
      return decodeDohResponse(new Uint8Array(await res.arrayBuffer()));
    } catch (e) {
      lastError = e;
      if (opts.signal?.aborted) throw e;
    }
  }
  throw lastError instanceof Error
    ? lastError
    : new Error("EU DoH resolvers unreachable");
}
