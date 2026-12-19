// TEMPORARY diag probe (gen15/16 re-apply, admin proxy-image hang). Remove in
// the fix PR. Runs inside rout / rout-admin via `bun -e` from the pull
// agent diag; prints one `bun-probe key=value` line per step, timings
// in ms, env NAMES/presence only -- never secret values.
const dgram = require("node:dgram");
const net = require("node:net");
const tls = require("node:tls");
const https = require("node:https");
const dns = require("node:dns");

const HOST = "i.ytimg.com";
const t0 = Date.now();
const log = (k, v) => console.log(`bun-probe ${k}=${v} t=${Date.now() - t0}ms`);
const errStr = (e) => `${e && e.code ? e.code : ""}:${String(e && e.message || e).slice(0, 120)}`;

// --- env shape (presence only; APP_MODE/resolver are infra, not secrets)
const present = (n) => (process.env[n] && process.env[n].trim() !== "" ? "1" : "0");
log("app_mode", process.env.APP_MODE || "unset");
log("node_env", process.env.NODE_ENV || "unset");
log("resolver", process.env.ROUT_LOCAL_RESOLVER || "unset");
for (const n of ["S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY", "S3_CLIENT_BUCKET",
  "S3_INTERNAL_BUCKET", "S3_BUCKET_NAME", "S3_REGION", "SCALEWAY_ACCESS_KEY",
  "SCALEWAY_SECRET_KEY", "SCALEWAY_CLIENT_BUCKET", "SCALEWAY_INTERNAL_BUCKET",
  "SCALEWAY_DEFAULT_BUCKET", "SCALEWAY_REGION", "STORAGE_PROVIDER",
  "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY",
  "ROUT_STANDBY", "SELFHOST_ENABLED"]) log(`env_${n}`, present(n));
// storageConfigured("internal") replication (s3.server.ts logic, presence only)
const pair = (present("S3_ACCESS_KEY_ID") === "1" && present("S3_SECRET_ACCESS_KEY") === "1") ||
  (present("SCALEWAY_ACCESS_KEY") === "1" && present("SCALEWAY_SECRET_KEY") === "1");
const internalBucket = ["S3_INTERNAL_BUCKET", "SCALEWAY_INTERNAL_BUCKET",
  "S3_BUCKET_NAME", "SCALEWAY_DEFAULT_BUCKET"].some((n) => present(n) === "1");
log("storage_internal_configured", pair && internalBucket ? "1" : "0");

// --- DNS wire helpers (same shape as doh-eu.server.ts encode/decode)
function encodeQuery(name, qtype, id) {
  const labels = name.split(".").flatMap((l) => [l.length, ...Buffer.from(l)]);
  return Buffer.from([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1,
    ...labels, 0, qtype >> 8, qtype & 255, 0, 1,
    0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
}
function readName(buf, off) {
  let pos = off, next = -1, jumps = 0; const parts = [];
  for (;;) {
    const len = buf[pos];
    if (len === 0) { if (next < 0) next = pos + 1; break; }
    if ((len & 0xc0) === 0xc0) {
      if (next < 0) next = pos + 2;
      if (++jumps > 16) throw new Error("ptr loop");
      pos = ((len & 0x3f) << 8) | buf[pos + 1]; continue;
    }
    parts.push(buf.subarray(pos + 1, pos + 1 + len).toString());
    pos += 1 + len;
  }
  return { name: parts.join("."), next };
}
function decodeAnswers(buf) {
  const rcode = buf[3] & 15, ad = (buf[3] & 0x20) !== 0;
  const qd = buf.readUInt16BE(4), an = buf.readUInt16BE(6);
  let pos = 12;
  for (let i = 0; i < qd; i++) pos = readName(buf, pos).next + 4;
  const out = [];
  for (let i = 0; i < an; i++) {
    pos = readName(buf, pos).next;
    const type = buf.readUInt16BE(pos), rdlen = buf.readUInt16BE(pos + 8);
    const start = pos + 10;
    if (type === 1 && rdlen === 4) out.push({ address: [...buf.subarray(start, start + 4)].join("."), family: 4 });
    if (type === 28 && rdlen === 16) {
      const g = []; for (let j = 0; j < 16; j += 2) g.push(buf.readUInt16BE(start + j).toString(16));
      out.push({ address: g.join(":"), family: 6 });
    }
    pos = start + rdlen;
  }
  return { rcode, ad, answers: out };
}
function unboundQuery(server, qtype, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const id = Math.floor(Math.random() * 65536);
    const sock = dgram.createSocket("udp4");
    const done = (v) => { try { sock.close(); } catch {} resolve({ ...v, ms: Date.now() - start }); };
    const timer = setTimeout(() => done({ error: "timeout" }), timeoutMs);
    sock.once("error", (e) => { clearTimeout(timer); done({ error: errStr(e) }); });
    sock.on("message", (msg, rinfo) => {
      if (rinfo.address !== server || msg.readUInt16BE(0) !== id) return;
      clearTimeout(timer);
      try { done(decodeAnswers(msg)); } catch (e) { done({ error: errStr(e) }); }
    });
    sock.send(encodeQuery(HOST, qtype, id), 53, server,
      (e) => { if (e) { clearTimeout(timer); done({ error: errStr(e) }); } });
  });
}

function tcpTls(address, family, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const start = Date.now();
    let tcpMs = -1;
    const sock = net.connect({ host: address, port: 443, family });
    const done = (v) => { try { sock.destroy(); } catch {} resolve({ ...v, ms: Date.now() - start, tcp_ms: tcpMs }); };
    sock.setTimeout(timeoutMs, () => done({ error: "timeout" }));
    sock.once("error", (e) => done({ error: errStr(e) }));
    sock.once("connect", () => {
      tcpMs = Date.now() - start;
      const secure = tls.connect({ socket: sock, servername: HOST, ALPNProtocols: ["h2", "http/1.1"] });
      secure.setTimeout(timeoutMs, () => done({ error: "tls_timeout" }));
      secure.once("error", (e) => done({ error: `tls:${errStr(e)}` }));
      secure.once("secureConnect", () => done({
        ok: 1, alpn: secure.alpnProtocol || "none",
        authorized: secure.authorized ? "1" : "0",
        remote: `${secure.remoteAddress}/${secure.remoteFamily}`,
      }));
    });
  });
}

// Exact replica of ssrf-guard pinnedHttpsRequest lookup semantics.
function pinnedHttps(addresses, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const events = [];
    const lookup = (host, options, callback) => {
      events.push(`lookup fam=${options.family || 0} all=${!!options.all}@${Date.now() - start}`);
      const wanted = options.family ? addresses.filter((a) => a.family === options.family) : addresses;
      if (wanted.length === 0) return callback(Object.assign(new Error("none"), { code: "ENOTFOUND" }));
      if (options.all) return callback(null, wanted);
      callback(null, wanted[0].address, wanted[0].family);
    };
    const req = https.request(`https://${HOST}/favicon.ico`, {
      method: "GET", agent: false, lookup, servername: HOST,
      rejectUnauthorized: true,
      headers: { host: HOST, connection: "close", "accept-encoding": "identity" },
      signal: AbortSignal.timeout(timeoutMs),
    }, (res) => {
      events.push(`response ${res.statusCode}@${Date.now() - start}`);
      res.resume();
      res.once("end", () => resolve({ ok: 1, status: res.statusCode, ms: Date.now() - start, events: events.join(",") }));
      res.once("error", (e) => resolve({ error: errStr(e), ms: Date.now() - start, events: events.join(",") }));
    });
    req.once("socket", (s) => {
      s.once("lookup", (e, a, f) => events.push(`sock-lookup ${e ? errStr(e) : `${a}/${f}`}`));
      s.once("connect", () => events.push(`connect ${s.remoteAddress}/${s.remoteFamily}@${Date.now() - start}`));
      s.once("secureConnect", () => events.push(`secure alpn=${s.alpnProtocol || "none"}@${Date.now() - start}`));
    });
    req.once("error", (e) => resolve({ error: errStr(e), ms: Date.now() - start, events: events.join(",") }));
    req.end();
  });
}

async function timed(label, fn) {
  const start = Date.now();
  try { const v = await fn(); log(label, `${v} ms=${Date.now() - start}`); return v; }
  catch (e) { log(label, `error=${errStr(e)} ms=${Date.now() - start}`); return null; }
}

(async () => {
  const server = process.env.ROUT_LOCAL_RESOLVER;
  let addresses = [];
  if (server) {
    for (const [label, qtype] of [["unbound_a", 1], ["unbound_aaaa", 28]]) {
      const r = await unboundQuery(server, qtype);
      log(label, r.error ? `error=${r.error} ms=${r.ms}` :
        `rcode=${r.rcode} ad=${r.ad ? 1 : 0} answers=${r.answers.map((a) => a.address).join("|") || "none"} ms=${r.ms}`);
      if (r.answers) addresses.push(...r.answers);
    }
  }
  await timed("sysdns_lookup", () => new Promise((res, rej) =>
    dns.lookup(HOST, { all: true }, (e, a) => e ? rej(e) : res(a.map((x) => `${x.address}/${x.family}`).join("|")))));
  // DoH fallback transport: http2 connect to Quad9 (443 egress + ALPN)
  await timed("doh_h2_quad9", () => new Promise((res, rej) => {
    const http2 = require("node:http2");
    const session = http2.connect("https://dns.quad9.net");
    const timer = setTimeout(() => { session.destroy(); rej(new Error("timeout")); }, 4000);
    session.once("error", (e) => { clearTimeout(timer); rej(e); });
    session.once("connect", () => {
      clearTimeout(timer);
      const alpn = session.socket && session.socket.alpnProtocol;
      session.close(); res(`alpn=${alpn || "none"}`);
    });
  }));
  const v4 = addresses.find((a) => a.family === 4);
  const v6 = addresses.find((a) => a.family === 6);
  if (v4) { const r = await tcpTls(v4.address, 4); log("tcp_tls_v4", JSON.stringify(r)); }
  if (v6) { const r = await tcpTls(v6.address, 6); log("tcp_tls_v6", JSON.stringify(r)); }
  if (addresses.length) { const r = await pinnedHttps(addresses); log("pinned_https", JSON.stringify(r)); }
  if (v4) { const r = await pinnedHttps([v4]); log("pinned_https_v4only", JSON.stringify(r)); }
  await timed("fetch_direct", async () => {
    const r = await fetch(`https://${HOST}/favicon.ico`, { signal: AbortSignal.timeout(8000), redirect: "manual" });
    await r.arrayBuffer();
    return `status=${r.status}`;
  });
  log("done", "1");
  process.exit(0);
})().catch((e) => { log("fatal", errStr(e)); process.exit(0); });
