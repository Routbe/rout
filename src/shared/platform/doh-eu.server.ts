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
  "https://dns.quad9.net/dns-query",
  "https://unfiltered.joindns4.eu/dns-query",
  "https://dns.mullvad.net/dns-query",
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
  /** Test seam / explicit local Unbound address. Default: env. */
  localResolver?: string | null;
  requireAd?: boolean;
}

function localResolverAddress(opts: DohQueryOptions): string | null {
  const raw = opts.localResolver === undefined ? process.env.ROUT_LOCAL_RESOLVER : opts.localResolver;
  if (!raw) return null;
  const ip = raw.trim();
  // Only a private/loopback literal may be configured: this is the
  // on-VM Unbound, never an arbitrary external plain-DNS server.
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (v4) {
    const o = v4.slice(1).map(Number);
    if (o.some((n) => n > 255)) return null;
    if (o[0] === 127 || o[0] === 10 || (o[0] === 172 && o[1]! >= 16 && o[1]! <= 31) || (o[0] === 192 && o[1] === 168)) return ip;
    return null;
  }
  if (/^(::1|f[cd][0-9a-f:]*|fe[89ab][0-9a-f:]*)$/i.test(ip)) return ip;
  return null;
}

async function localDnsQuery(name: string, type: DohType, server: string, signal: AbortSignal): Promise<DohResult> {
  const dgram = await import("node:dgram");
  const net = await import("node:net");
  const query = encodeDohQuery(name, type);
  const id = Math.floor(Math.random() * 65536);
  query[0] = id >> 8; query[1] = id & 255;
  const family = server.includes(":") ? "udp6" : "udp4";
  const bytes = await new Promise<Uint8Array>((resolve, reject) => {
    const socket = dgram.createSocket(family);
    const done = (fn: () => void) => { socket.close(); fn(); };
    const onAbort = () => done(() => reject(new Error("local DNS aborted")));
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    socket.once("error", (e) => { signal.removeEventListener("abort", onAbort); done(() => reject(e)); });
    socket.on("message", (msg, rinfo) => {
      if (rinfo.address !== server || rinfo.port !== 53) return;
      if (msg.length < 2 || ((msg[0]! << 8) | msg[1]!) !== id) return;
      signal.removeEventListener("abort", onAbort);
      done(() => resolve(new Uint8Array(msg)));
    });
    socket.send(query, 53, server, (e) => { if (e) { signal.removeEventListener("abort", onAbort); done(() => reject(e)); } });
  });
  if ((bytes[2]! & 0x02) === 0) return decodeDohResponse(bytes);
  // Truncated: retry over TCP to the same local resolver.
  const tcpBytes = await new Promise<Uint8Array>((resolve, reject) => {
    const socket = net.connect({ host: server, port: 53 });
    const chunks: Buffer[] = []; let total = 0;
    const fail = (e: Error) => { socket.destroy(); reject(e); };
    const onAbort = () => fail(new Error("local DNS aborted"));
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    socket.once("error", fail);
    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk); total += chunk.length;
      if (total > 65537) return fail(new Error("local DNS response too large"));
      if (total >= 2) {
        const len = (Buffer.concat(chunks)[0]! << 8) | Buffer.concat(chunks)[1]!;
        if (total >= len + 2) {
          signal.removeEventListener("abort", onAbort); socket.end();
          resolve(new Uint8Array(Buffer.concat(chunks).subarray(2, len + 2)));
        }
      }
    });
    const framed = Buffer.alloc(query.length + 2);
    framed.writeUInt16BE(query.length, 0); framed.set(query, 2);
    socket.write(framed);
  });
  if (tcpBytes.length < 2 || ((tcpBytes[0]! << 8) | tcpBytes[1]!) !== id) throw new Error("local DNS id mismatch");
  return decodeDohResponse(tcpBytes);
}

async function dohHttp2(base: string, name: string, type: DohType, signal: AbortSignal): Promise<DohResult> {
  const http2 = await import("node:http2");
  const url = new URL(dohWireUrl(base, name, type));
  if (url.protocol !== "https:" || (url.port && url.port !== "443")) throw new Error("DoH endpoint must be https:443");
  return await new Promise<DohResult>((resolve, reject) => {
    const session = http2.connect(url.origin);
    const fail = (e: Error) => { session.destroy(); reject(e); };
    const onAbort = () => fail(new Error("DoH aborted"));
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    session.once("error", fail);
    session.once("connect", () => {
      // Quad9 requires HTTP/2; refuse silent HTTP/1.1 downgrade.
      if ((session.socket as { alpnProtocol?: string }).alpnProtocol !== "h2") return fail(new Error("DoH ALPN is not h2"));
      const req = session.request({ ":method": "GET", ":path": `${url.pathname}${url.search}`, accept: "application/dns-message" });
      let status = 0; const chunks: Buffer[] = []; let total = 0;
      req.on("response", (h) => { status = Number(h[":status"] ?? 0); });
      req.on("data", (c: Buffer) => { chunks.push(c); total += c.length; if (total > 65536) fail(new Error("DoH response too large")); });
      req.once("error", fail);
      req.once("end", () => {
        signal.removeEventListener("abort", onAbort); session.close();
        if (status !== 200) return reject(new Error(`DoH HTTP ${status}`));
        try { resolve(decodeDohResponse(new Uint8Array(Buffer.concat(chunks)))); } catch (e) { reject(e as Error); }
      });
      req.end();
    });
  });
}

/**
 * Local DNSSEC-validating Unbound first (when configured), then EU/CH
 * RFC 8484 DoH over HTTP/2:443. Returns first decoded response;
 * throws when every resolver fails. Never plain external DNS, never
 * a non-443 DoH port.
 */
export async function dohQuery(
  name: string,
  type: DohType,
  opts: DohQueryOptions = {},
): Promise<DohResult> {
  const deadline = Date.now() + (opts.timeoutMs ?? 5000);
  const attemptSignal = (capMs: number) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error("DNS deadline exceeded");
    const t = AbortSignal.timeout(Math.min(capMs, remaining));
    return opts.signal ? AbortSignal.any([opts.signal, t]) : t;
  };
  let lastError: unknown = null;
  // Unit tests stub global fetch; production always HTTP/2 (Quad9
  // refuses HTTP/1.1). Boot e2e + live prove the H2 path.
  const fetchTransport = opts.fetchImpl ?? (process.env.NODE_ENV === "test" ? fetch : null);
  const local = fetchTransport ? null : localResolverAddress(opts);
  const t0 = Date.now();
  if (local) {
    try { const r=await localDnsQuery(name, type, local, attemptSignal(1500)); console.info(`[proxy-image] step=doh_local_${type} ms=${Date.now()-t0}`); if (!opts.requireAd || r.ad) return r; lastError=new Error("DNSSEC AD required"); }
    catch (e) { console.info(`[proxy-image] step=doh_local_${type}_error ms=${Date.now()-t0} error=${e instanceof Error ? e.name : "unknown"}`); lastError = e; if (opts.signal?.aborted) throw e; }
  } else console.info(`[proxy-image] step=doh_local_${type}_skipped ms=0`);
  for (const base of EU_DOH_ENDPOINTS) {
    try {
      const signal = attemptSignal(2500);
      if (fetchTransport) {
        const res = await fetchTransport(dohWireUrl(base, name, type), {
          headers: { accept: "application/dns-message" }, redirect: "manual", signal,
        });
        if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
        const r=decodeDohResponse(new Uint8Array(await res.arrayBuffer())); if (!opts.requireAd || r.ad) return r; throw new Error("DNSSEC AD required");
      }
      const r=await dohHttp2(base, name, type, signal); console.info(`[proxy-image] step=doh_h2_${type} ms=${Date.now()-t0}`); if (!opts.requireAd || r.ad) return r; throw new Error("DNSSEC AD required");
    } catch (e) {
      lastError = e;
      if (opts.signal?.aborted) throw e;
    }
  }
  throw lastError instanceof Error ? lastError : new Error("EU DoH resolvers unreachable");
}
