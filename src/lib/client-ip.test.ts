import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalIp, clientIp, isLoopbackIp, peerIp, sanitizeSelfhostForwardingHeaders, trustedClientIp } from "./client-ip";

const req = (headers: Record<string, string>) => new Request("https://rout.be/api/x", { headers });

describe("trusted-proxy client IP (Prio-1)", () => {
  it("never trusts visitor-writable cf-connecting-ip or x-forwarded-for", () => {
    expect(clientIp(req({ "cf-connecting-ip": "203.0.113.9" }))).toBe("unknown");
    expect(clientIp(req({ "x-forwarded-for": "203.0.113.9" }))).toBe("unknown");
    expect(
      clientIp(req({ "cf-connecting-ip": "203.0.113.9", "x-forwarded-for": "198.51.100.1" })),
    ).toBe("unknown");
    // Spoofed headers cannot override or dilute the edge-set address.
    expect(
      clientIp(
        req({
          "cf-connecting-ip": "203.0.113.9",
          "x-forwarded-for": "203.0.113.9",
          "x-real-ip": "198.51.100.7",
        }),
      ),
    ).toBe("198.51.100.7");
  });

  it("accepts the Vercel edge headers, singly or agreeing", () => {
    expect(clientIp(req({ "x-real-ip": "198.51.100.7" }))).toBe("198.51.100.7");
    expect(clientIp(req({ "x-vercel-forwarded-for": "198.51.100.7" }))).toBe("198.51.100.7");
    expect(
      clientIp(req({ "x-real-ip": "198.51.100.7", "x-vercel-forwarded-for": "198.51.100.7" })),
    ).toBe("198.51.100.7");
  });

  it("fails closed on missing, malformed, chained or disagreeing edge headers", () => {
    expect(clientIp(req({}))).toBe("unknown");
    expect(trustedClientIp(new Headers())).toBeNull();
    expect(clientIp(req({ "x-real-ip": "not-an-ip" }))).toBe("unknown");
    expect(clientIp(req({ "x-real-ip": "999.1.1.1" }))).toBe("unknown");
    expect(clientIp(req({ "x-real-ip": "203.0.113.1, 198.51.100.7" }))).toBe("unknown");
    expect(clientIp(req({ "x-vercel-forwarded-for": "203.0.113.1, 198.51.100.7" }))).toBe(
      "unknown",
    );
    // Disagreement = spoof attempt or broken edge: no guessing.
    expect(
      clientIp(req({ "x-real-ip": "198.51.100.7", "x-vercel-forwarded-for": "203.0.113.9" })),
    ).toBe("unknown");
    // A malformed trusted header poisons the request even beside a valid one.
    expect(
      clientIp(req({ "x-real-ip": "garbage", "x-vercel-forwarded-for": "198.51.100.7" })),
    ).toBe("unknown");
  });

  it("canonicalises so textual variants share one bucket", () => {
    expect(canonicalIp("2001:0DB8:0000:0000:0000:0000:0000:0001")).toBe("2001:db8::1");
    expect(canonicalIp("2001:db8:0:0:1:0:0:1")).toBe("2001:db8::1:0:0:1");
    expect(canonicalIp("::ffff:203.0.113.7")).toBe("203.0.113.7");
    expect(canonicalIp("::ffff:cb00:7107")).toBe("203.0.113.7");
    expect(canonicalIp("010.0.0.1")).toBeNull();
    expect(canonicalIp("203.0.113.07")).toBeNull();
    expect(
      clientIp(req({ "x-real-ip": "::ffff:203.0.113.7", "x-vercel-forwarded-for": "203.0.113.7" })),
    ).toBe("203.0.113.7");
  });

  it("no app or worker code reads the spoofable headers any more", () => {
    const roots = ["src", "worker"];
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else if (/\.(ts|tsx)$/.test(name) && !name.endsWith(".test.ts")) {
          const text = readFileSync(path, "utf8");
          // Reads, not mentions: header names passed to a getter.
          if (/\(\s*["'](cf-connecting-ip|x-forwarded-for|cf-ipcountry)["']\s*\)/.test(text)) {
            offenders.push(path);
          }
          if (/ipAddressHeaders:\s*\[[^\]]*(cf-connecting-ip|x-forwarded-for)/.test(text)) {
            offenders.push(path);
          }
        }
      }
    };
    roots.forEach(walk);
    expect(offenders).toEqual([]);
  });

  it("self-host: forwarding headers survive only from a loopback peer", () => {
    const selfhost = { SELFHOST_ENABLED: "true" };
    const withPeer = (peer: string | undefined, headers: Record<string, string>) => {
      const r = req(headers) as Request & { ip?: string };
      if (peer !== undefined) r.ip = peer;
      return r;
    };
    const spoof = { "x-real-ip": "203.0.113.9", "x-forwarded-for": "203.0.113.9" };
    // Host-network Caddy -> 127.0.0.1 backend: peer loopback, edge header kept.
    for (const peer of ["127.0.0.1", "127.5.0.9", "::1", "::ffff:127.0.0.1"]) {
      const out = sanitizeSelfhostForwardingHeaders(withPeer(peer, spoof), selfhost);
      expect(clientIp(out), peer).toBe("203.0.113.9");
    }
    // Direct/non-loopback or unknown peer: headers deleted, shared bucket.
    for (const peer of ["198.51.100.7", "172.18.0.1", "2001:db8::1", "garbage", undefined]) {
      const out = sanitizeSelfhostForwardingHeaders(withPeer(peer, spoof), selfhost);
      expect(out.headers.get("x-real-ip"), String(peer)).toBeNull();
      expect(out.headers.get("x-forwarded-for"), String(peer)).toBeNull();
      expect(clientIp(out), String(peer)).toBe("unknown");
    }
    // Non-self-host (Vercel edge) is untouched even without a peer.
    const vercel = sanitizeSelfhostForwardingHeaders(withPeer(undefined, spoof), {});
    expect(clientIp(vercel)).toBe("203.0.113.9");
    expect(isLoopbackIp("::ffff:198.51.100.7")).toBe(false);
    expect(peerIp(withPeer("::ffff:127.0.0.1", {}))).toBe("127.0.0.1");
  });

  it("the single-sovereign Caddy edges set x-real-ip from the socket, loopback backends only", () => {
    for (const file of ["infra/single-sovereign/Caddyfile", "infra/single-sovereign/Caddyfile.internal"]) {
      const caddy = readFileSync(file, "utf8");
      expect(caddy.match(/header_up X-Real-IP \{remote_host\}/g), file).toHaveLength(1);
      expect(caddy, file).toContain("import rout_proxy 127.0.0.1:3000");
      expect(caddy, file).toContain("import rout_proxy 127.0.0.1:3001");
      expect(caddy, file).not.toContain("rout:3000");
      expect(caddy, file).not.toContain("rout-admin:3000");
      expect(caddy, file).toContain("header_up -X-Forwarded-For");
    }
    const compose = readFileSync("infra/single-sovereign/compose.yml", "utf8");
    expect(compose).toContain('"127.0.0.1:3000:3000"');
    expect(compose).toContain('"127.0.0.1:3001:3000"');
    expect(compose).toContain("network_mode: host");
    expect(compose).not.toContain("0.0.0.0:80");
  });

  it("the Fase 5 Caddy edge overwrites/strips every forwarding header", () => {
    const caddy = readFileSync("Caddyfile", "utf8");
    // Both reverse_proxy blocks (app + omni /events).
    expect(caddy.match(/header_up X-Real-IP \{remote_host\}/g)).toHaveLength(2);
    expect(caddy.match(/header_up -CF-Connecting-IP/g)).toHaveLength(2);
    expect(caddy.match(/header_up -X-Vercel-Forwarded-For/g)).toHaveLength(2);
    expect(caddy.match(/header_up X-Forwarded-For \{remote_host\}/g)).toHaveLength(2);
  });
});
