import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { isPrivateOrLoopbackIp, readyzGuard } from "./readyz-guard";

const TOKEN = "readyz-test-token-0123456789abcdef";
const req = (headers: Record<string, string> = {}) =>
  new Request("https://rout.be/api/readyz", { headers });

describe("readyz hard shield", () => {
  it("never answers a public caller on Vercel (no token, no self-host)", async () => {
    expect((await readyzGuard(req({ "x-real-ip": "203.0.113.7" }), {}))?.status).toBe(401);
    expect((await readyzGuard(req(), { VERCEL_ENV: "production" }))?.status).toBe(401);
    // Even a private-looking edge address gains nothing off self-host.
    expect((await readyzGuard(req({ "x-real-ip": "127.0.0.1" }), {}))?.status).toBe(401);
  });

  it("token configured: bearer is mandatory for everyone, constant-time checked", async () => {
    const env = { READYZ_TOKEN: TOKEN, SELFHOST_ENABLED: "true" };
    expect(await readyzGuard(req({ authorization: `Bearer ${TOKEN}` }), env)).toBeNull();
    expect((await readyzGuard(req({ authorization: "Bearer wrong-token-0123456789abcdef" }), env))?.status).toBe(401);
    expect((await readyzGuard(req(), env))?.status).toBe(401);
    // Private network no longer bypasses a configured token (spoofed
    // x-real-ip against a directly reachable app port gains nothing).
    expect((await readyzGuard(req({ "x-real-ip": "127.0.0.1" }), env))?.status).toBe(401);
    // Token in a URL or another header is never accepted.
    expect((await readyzGuard(req({ "x-readyz-token": TOKEN }), env))?.status).toBe(401);
  });

  it("a configured-but-short token fails closed", async () => {
    const env = { READYZ_TOKEN: "short" };
    expect((await readyzGuard(req({ authorization: "Bearer short" }), env))?.status).toBe(503);
  });

  it("no token: strict private/loopback only, and only on self-host", async () => {
    const env = { SELFHOST_ENABLED: "true" };
    for (const ip of ["127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.9", "169.254.1.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1"]) {
      expect(await readyzGuard(req({ "x-real-ip": ip }), env), ip).toBeNull();
    }
    for (const ip of ["203.0.113.7", "8.8.8.8", "172.32.0.1", "100.64.0.1", "2001:db8::1", "0.0.0.0"]) {
      expect((await readyzGuard(req({ "x-real-ip": ip }), env))?.status, ip).toBe(401);
    }
    // No edge header (direct public hit), a chain, or spoofable headers: shut.
    expect((await readyzGuard(req(), env))?.status).toBe(401);
    expect((await readyzGuard(req({ "x-real-ip": "127.0.0.1, 203.0.113.7" }), env))?.status).toBe(401);
    expect((await readyzGuard(req({ "x-forwarded-for": "127.0.0.1" }), env))?.status).toBe(401);
    expect((await readyzGuard(req({ "cf-connecting-ip": "127.0.0.1" }), env))?.status).toBe(401);
  });

  it("classifies addresses strictly", () => {
    expect(isPrivateOrLoopbackIp("172.15.0.1")).toBe(false);
    expect(isPrivateOrLoopbackIp("172.31.255.255")).toBe(true);
    expect(isPrivateOrLoopbackIp("010.0.0.1")).toBe(false);
    expect(isPrivateOrLoopbackIp("not-an-ip")).toBe(false);
    expect(isPrivateOrLoopbackIp("::ffff:203.0.113.7")).toBe(false);
  });

  it("healthz stays minimal: alive only, no schema/database/internal detail", () => {
    const src = readFileSync("src/routes/api_.healthz.ts", "utf8");
    expect(src).toContain('{ status: "alive" }');
    expect(src).not.toMatch(/@\/lib\/(neon|schema-version|draining)|process\.env/);
  });

  it("readyz route runs the guard before any database or schema answer", () => {
    const src = readFileSync("src/routes/api_.readyz.ts", "utf8");
    expect(src.indexOf("readyzGuard")).toBeGreaterThan(-1);
    expect(src.indexOf("readyzGuard")).toBeLessThan(src.indexOf("SELECT 1"));
    expect(src.indexOf("readyzGuard")).toBeLessThan(src.indexOf("CODE_SCHEMA_LEVEL"));
  });
});
