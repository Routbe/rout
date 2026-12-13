#!/usr/bin/env bun
/**
 * Pinnacle compliance gate CLI (read-only).
 * Usage: bun scripts/compliance-gate.ts [--base https://rout.be]
 *        [--profile current|pinnacle|admin] [--json] [--proxy http://host:3128]
 * --profile admin judges the admin host (e.g. --base https://rout.dlp.li):
 * sign-in redirects and no public health/security.txt/OIDC leak.
 * --proxy tunnels the raw TLS/openssl probes through an HTTP CONNECT
 * proxy (fetch already honours the runtime proxy); credentials in the
 * proxy URL are used for the CONNECT only and never printed.
 * Gathers observations (headers on every required path incl. the 404,
 * security.txt, health schema, TLS leaf/group, DNS via DoH) and judges
 * them with the pure evaluator in src/lib/compliance-gate.ts.
 * Exit 1 when any check fails; warnings never pass silently, they print.
 * No writes anywhere: GETs, one TLS handshake, DoH queries, and an
 * openssl s_client probe for the PQ group when openssl supports it.
 */
import { execFile } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { connect as netConnect, type Socket } from "node:net";
import { connect } from "node:tls";
import { promisify } from "node:util";
import {
  evaluateCompliance,
  gateVerdict,
  REQUIRED_PATHS,
  type ComplianceObservation,
  type ComplianceProfile,
  type DnsObservation,
  type ObservedResponse,
  type TlsObservation,
} from "../src/lib/compliance-gate";

const execFileAsync = promisify(execFile);
const args = process.argv.slice(2);
const argValue = (name: string, fallback: string) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};
const base = new URL(argValue("--base", "https://rout.be"));
const profile = argValue("--profile", "current") as ComplianceProfile;
if (profile !== "current" && profile !== "pinnacle" && profile !== "admin") {
  console.error("--profile must be current, pinnacle or admin");
  process.exit(2);
}
const host = base.hostname;
const proxy = argValue("--proxy", "");

async function observeResponses(): Promise<ObservedResponse[]> {
  const out: ObservedResponse[] = [];
  for (const path of REQUIRED_PATHS) {
    try {
      const res = await fetch(new URL(path, base), {
        redirect: "manual",
        headers: { "user-agent": "rout-compliance-gate/1 (read-only)" },
        signal: AbortSignal.timeout(20_000),
      });
      const headers: Record<string, string> = {};
      res.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));
      // Bodies only where a check reads them; the admin profile also
      // judges the OIDC body for a public-metadata leak.
      const body =
        path === "/.well-known/security.txt" ||
        path === "/api/health" ||
        (profile === "admin" && path === "/.well-known/openid-configuration")
          ? await res.text()
          : undefined;
      out.push({ path, status: res.status, headers, body });
    } catch (e) {
      out.push({ path, status: 0, headers: {}, body: undefined });
      console.error(`fetch ${path} failed: ${e instanceof Error ? e.message : e}`);
    }
  }
  return out;
}

async function pqGroupProbe(): Promise<string | null> {
  try {
    const { stdout, stderr } = await execFileAsync(
      "openssl",
      [
        "s_client",
        "-connect",
        `${host}:443`,
        "-servername",
        host,
        "-groups",
        "X25519MLKEM768",
        "-brief",
        ...(proxy ? ["-proxy", new URL(proxy).host] : []),
      ],
      { timeout: 20_000, input: "" },
    ).catch((e: { stdout?: string; stderr?: string }) => ({
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    }));
    const text = `${stdout}\n${stderr}`;
    const m =
      /Negotiated TLS1\.3 group:\s*(\S+)/.exec(text) ?? /Server Temp Key:\s*(\S+)/.exec(text);
    return m?.[1] ?? null;
  } catch {
    return null;
  }
}

function tunnelSocket(): Promise<Socket | undefined> {
  if (!proxy) return Promise.resolve(undefined);
  const url = new URL(proxy);
  return new Promise((resolve) => {
    const raw = netConnect(Number(url.port || 3128), url.hostname, () => {
      const auth = url.username
        ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(url.username)}:${decodeURIComponent(url.password)}`).toString("base64")}\r\n`
        : "";
      raw.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n${auth}\r\n`);
    });
    let buf = "";
    raw.on("data", (chunk) => {
      buf += chunk.toString("latin1");
      if (!buf.includes("\r\n\r\n")) return;
      raw.removeAllListeners("data");
      resolve(/^HTTP\/1\.[01] 200/.test(buf) ? raw : undefined);
      if (!/^HTTP\/1\.[01] 200/.test(buf)) raw.destroy();
    });
    raw.setTimeout(15_000, () => {
      raw.destroy();
      resolve(undefined);
    });
    raw.on("error", () => resolve(undefined));
  });
}

function parseCertDate(value: string | undefined): string | null {
  if (!value) return null;
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

async function observeTls(): Promise<TlsObservation | null> {
  const tunnel = await tunnelSocket();
  if (proxy && !tunnel) return null;
  return new Promise((resolve) => {
    const socket = connect(
      { host, port: 443, servername: host, ALPNProtocols: ["h2", "http/1.1"], socket: tunnel },
      async () => {
        try {
          const cert = socket.getPeerX509Certificate();
          const x509 = cert ? new X509Certificate(cert.raw) : null;
          const key = x509?.publicKey;
          const details = key?.asymmetricKeyDetails as { namedCurve?: string } | undefined;
          resolve({
            protocol: socket.getProtocol(),
            keyType: key?.asymmetricKeyType ?? null,
            namedCurve: details?.namedCurve ?? null,
            // getPeerCertificate dates ("Dec 12 00:00:00 2026 GMT") parse
            // reliably; X509Certificate.validFrom formats vary by runtime.
            validFrom: parseCertDate(socket.getPeerCertificate()?.valid_from ?? x509?.validFrom),
            validTo: parseCertDate(socket.getPeerCertificate()?.valid_to ?? x509?.validTo),
            subjectAltNames: (x509?.subjectAltName ?? "")
              .split(",")
              .map((s) => s.trim().replace(/^DNS:/, ""))
              .filter(Boolean),
            issuer: x509?.issuer ?? null,
            negotiatedGroup: await pqGroupProbe(),
            viaProxy: Boolean(proxy),
          });
        } catch {
          resolve(null);
        } finally {
          socket.end();
        }
      },
    );
    socket.setTimeout(20_000, () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => resolve(null));
  });
}

interface DohAnswer {
  AD?: boolean;
  Answer?: { type: number; data: string }[];
}
async function doh(name: string, type: string): Promise<DohAnswer | null> {
  try {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      {
        headers: { accept: "application/dns-json" },
        signal: AbortSignal.timeout(15_000),
      },
    );
    return (await res.json()) as DohAnswer;
  } catch {
    return null;
  }
}

async function observeDns(): Promise<DnsObservation | null> {
  const [a, aaaa, caa, ds] = await Promise.all([
    doh(host, "A"),
    doh(host, "AAAA"),
    doh(host, "CAA"),
    doh(host, "DS"),
  ]);
  if (!a && !aaaa && !caa && !ds) return null;
  const data = (r: DohAnswer | null) => (r?.Answer ?? []).map((x) => x.data);
  return {
    a: data(a),
    aaaa: data(aaaa),
    caa: data(caa),
    dnssecValidated: a?.AD ?? null,
    dsPresent: ds ? data(ds).length > 0 : null,
  };
}

const observation: ComplianceObservation = {
  host,
  observedAt: new Date().toISOString(),
  responses: await observeResponses(),
  tls: await observeTls(),
  dns: await observeDns(),
};
const checks = evaluateCompliance(observation, profile);
const verdict = gateVerdict(checks);

if (args.includes("--json")) {
  console.log(
    JSON.stringify({ base: base.origin, profile, verdict, observation, checks }, null, 2),
  );
} else {
  console.log(`compliance gate: ${base.origin} profile=${profile} at ${observation.observedAt}`);
  for (const c of checks) console.log(`${c.status.toUpperCase().padEnd(4)} ${c.id} — ${c.detail}`);
  const counts = { pass: 0, warn: 0, fail: 0 };
  for (const c of checks) counts[c.status]++;
  console.log(`verdict=${verdict} pass=${counts.pass} warn=${counts.warn} fail=${counts.fail}`);
}
process.exit(verdict === "pass" ? 0 : 1);
