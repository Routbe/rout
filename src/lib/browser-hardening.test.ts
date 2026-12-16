import { describe, expect, it } from "vitest";
import { buildContentSecurityPolicy, securityHeaders } from "@/lib/security-headers";
import { ensureRequestNonce, generateCspNonce, requestNonce } from "@/lib/csp-nonce";
import { fetchMetadataDecision } from "@/lib/fetch-metadata";
import { summarizeBrowserReports } from "@/lib/browser-reports";
import { SECURITY_TXT } from "@/lib/security-txt";
import "@/lib/zod-jitless";
import { z } from "zod";
import { withEdgeHeaders } from "@/lib/seo/response-edge";

const NONCE = "abcDEF123-_xyz";

describe("strict CSP", () => {
  it("nonce + strict-dynamic, no unsafe-inline/unsafe-eval in script-src", () => {
    for (const path of ["/", "/jan", "/auth", "/settings", "/studio", "/secure/password"]) {
      const csp = buildContentSecurityPolicy(path, NONCE);
      const scriptSrc = csp.split("; ").find((d) => d.startsWith("script-src")) ?? "";
      expect(scriptSrc, path).toContain(`'nonce-${NONCE}'`);
      expect(scriptSrc, path).toContain("'strict-dynamic'");
      expect(scriptSrc, path).not.toContain("unsafe-inline");
      expect(scriptSrc, path).not.toContain("'unsafe-eval'");
      expect(csp, path).toContain("object-src 'none'");
      expect(csp, path).toContain("base-uri 'self'");
      expect(csp, path).toContain("require-trusted-types-for 'script'");
      expect(csp, path).toContain(
        "trusted-types rout-svg rout-style rout-code rout-preview rout-worker",
      );
      expect(csp, path).not.toContain("trusted-types default");
      expect(csp, path).not.toContain("allow-duplicates");
      expect(csp, path).toContain("report-to csp");
    }
  });
  it("style-src has no unsafe-inline; style attributes refused everywhere", () => {
    for (const path of [
      "/",
      "/jan",
      "/auth",
      "/login",
      "/settings",
      "/studio",
      "/admin",
      "/console",
      "/secure/password",
    ]) {
      const csp = buildContentSecurityPolicy(path, NONCE);
      const styleSrc = csp.split("; ").find((d) => d.startsWith("style-src ")) ?? "";
      const styleElem = csp.split("; ").find((d) => d.startsWith("style-src-elem")) ?? "";
      expect(styleSrc, path).not.toContain("unsafe-inline");
      expect(styleElem, path).toContain(`'nonce-${NONCE}'`);
      expect(styleElem, path).not.toContain("unsafe-inline");
      // Public, studio, auth/secure and admin alike: no style attributes,
      // no hash exceptions. Dynamic styles go through DynStyle (nonce'd
      // scoped style element for SSR, CSSOM on the client).
      expect(csp, path).toContain("style-src-attr 'none'");
      expect(csp, path).not.toContain("unsafe-hashes");
    }
  });
  it("wasm-unsafe-eval only on documentation surfaces", () => {
    expect(buildContentSecurityPolicy("/console/docs/intro", NONCE)).toContain(
      "'wasm-unsafe-eval'",
    );
    for (const path of ["/", "/auth", "/studio", "/secure", "/jan"]) {
      expect(buildContentSecurityPolicy(path, NONCE), path).not.toContain("wasm-unsafe-eval");
    }
  });
  it("connect-src allowlist on strict paths, no wss anywhere", () => {
    for (const path of ["/settings", "/studio", "/admin", "/console"]) {
      const csp = buildContentSecurityPolicy(path, NONCE);
      const connect = csp.split("; ").find((d) => d.startsWith("connect-src")) ?? "";
      expect(connect, path).toBe(
        "connect-src 'self' https://nominatim.openstreetmap.org https://api.stripe.com https://m.stripe.network",
      );
      expect(csp, path).toContain("frame-src 'self' blob:");
    }
    expect(buildContentSecurityPolicy("/auth", NONCE)).toContain("connect-src 'self';");
    const pub = buildContentSecurityPolicy("/jan", NONCE);
    expect(pub).toContain("connect-src 'self' https:");
    expect(pub).not.toContain("wss:");
  });
  it("frame-ancestors none on sensitive paths, self on public profiles", () => {
    for (const path of [
      "/auth",
      "/login",
      "/settings",
      "/studio",
      "/admin",
      "/console",
      "/secure/x",
    ]) {
      expect(buildContentSecurityPolicy(path, NONCE), path).toContain("frame-ancestors 'none'");
    }
    expect(buildContentSecurityPolicy("/jan", NONCE)).toContain("frame-ancestors 'self'");
    expect(buildContentSecurityPolicy("/jan/tip", NONCE)).not.toContain("dlp.li");
  });
});

describe("header set", () => {
  it("no-referrer, COOP/CORP same-origin, reporting, permissions locked down", () => {
    const h = securityHeaders(true, "/jan", { nonce: NONCE });
    expect(h["Referrer-Policy"]).toBe("no-referrer");
    expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(h["Cross-Origin-Resource-Policy"]).toBe("same-origin");
    expect(h["Reporting-Endpoints"]).toContain('csp="/api/public/reports"');
    expect(h["Permissions-Policy"]).toContain("camera=()");
    expect(h["Permissions-Policy"]).toContain("geolocation=()");
    expect(h["Permissions-Policy"]).toContain("publickey-credentials-get=(self)");
    expect(h["X-Frame-Options"]).toBe("SAMEORIGIN");
    expect(securityHeaders(true, "/auth")["X-Frame-Options"]).toBe("DENY");
    expect(securityHeaders(true, "/api/public/badge/jan")["Cross-Origin-Resource-Policy"]).toBe(
      "cross-origin",
    );
  });
});

describe("headers on redirects and errors", () => {
  const req = (url: string) => new Request(url);
  it.each([301, 308, 404, 500])("status %i carries the full header set", (status) => {
    const request = req("https://rout.be/jan");
    const nonce = ensureRequestNonce(request);
    const out = withEdgeHeaders(request, new Response("x", { status }), { nonce });
    expect(out.headers.get("content-security-policy")).toContain(`'nonce-${nonce}'`);
    expect(out.headers.get("strict-transport-security")).toContain("preload");
    expect(out.headers.get("x-frame-options")).toBe("SAMEORIGIN");
    expect(out.headers.get("referrer-policy")).toBe("no-referrer");
    expect(out.headers.get("cross-origin-opener-policy")).toBe("same-origin");
    expect(out.headers.get("reporting-endpoints")).toContain("/api/public/reports");
  });
  it("nonce is per-request and stable within a request", () => {
    const a = req("https://rout.be/");
    const b = req("https://rout.be/");
    expect(ensureRequestNonce(a)).toBe(ensureRequestNonce(a));
    expect(requestNonce(a)).not.toBe(ensureRequestNonce(b));
    expect(generateCspNonce()).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });
});

describe("fetch metadata gate", () => {
  const post = (url: string, headers: Record<string, string> = {}) =>
    new Request(url, { method: "POST", headers });
  it("allows same-origin and non-browser mutating requests", () => {
    expect(
      fetchMetadataDecision(post("https://rout.be/api/x", { "sec-fetch-site": "same-origin" }))
        .allowed,
    ).toBe(true);
    expect(fetchMetadataDecision(post("https://rout.be/api/x")).allowed).toBe(true);
    expect(
      fetchMetadataDecision(
        new Request("https://rout.be/settings", { headers: { "sec-fetch-site": "cross-site" } }),
      ).allowed,
    ).toBe(true);
  });
  it("refuses cross-site and same-site (user subdomain) mutations", () => {
    expect(
      fetchMetadataDecision(post("https://rout.be/_serverFn/x", { "sec-fetch-site": "cross-site" }))
        .allowed,
    ).toBe(false);
    expect(
      fetchMetadataDecision(post("https://rout.be/_serverFn/x", { "sec-fetch-site": "same-site" }))
        .allowed,
    ).toBe(false);
    expect(
      fetchMetadataDecision(post("https://rout.be/api/x", { origin: "https://jan.rout.be" }))
        .allowed,
    ).toBe(false);
    expect(
      fetchMetadataDecision(post("https://rout.be/api/x", { origin: "https://rout.be" })).allowed,
    ).toBe(true);
  });
  it("exempts signed webhooks and bearer protocol lanes", () => {
    for (const path of [
      "/api/public/stripe-webhook",
      "/api/public/oauth/token",
      "/api/public/oid4vci/credential",
      "/api/public/cron/cleanup-assets",
      "/api/auth/callback/apple",
      "/api/mcp",
    ]) {
      expect(
        fetchMetadataDecision(post(`https://rout.be${path}`, { "sec-fetch-site": "cross-site" }))
          .allowed,
        path,
      ).toBe(true);
    }
  });
});

describe("zero-leak reports", () => {
  it("keeps directive + blocked origin + document path only", () => {
    const [summary] = summarizeBrowserReports([
      {
        type: "csp-violation",
        url: "https://rout.be/jan?token=secret",
        body: {
          effectiveDirective: "script-src",
          blockedURL: "https://evil.example/x.js?y=1",
          documentURL: "https://rout.be/jan?token=secret#frag",
          disposition: "enforce",
        },
      },
    ]);
    expect(summary).toEqual({
      type: "csp-violation",
      directive: "script-src",
      blockedOrigin: "https://evil.example",
      documentPath: "/jan",
      disposition: "enforce",
    });
    expect(JSON.stringify(summary)).not.toContain("secret");
  });
  it("parses the legacy csp-report shape and caps count", () => {
    const legacy = summarizeBrowserReports({
      "csp-report": {
        "violated-directive": "img-src",
        "blocked-uri": "data",
        "document-uri": "https://rout.be/",
      },
    });
    expect(legacy[0]?.blockedOrigin).toBe("data");
    const many = summarizeBrowserReports(
      Array.from({ length: 50 }, () => ({ type: "csp-violation", body: {} })),
    );
    expect(many).toHaveLength(20);
  });
});

describe("security.txt and zod jitless", () => {
  it("RFC 9116 fields present, expiry in the future", () => {
    expect(SECURITY_TXT).toContain("Contact: mailto:hallo@rout.be");
    expect(SECURITY_TXT).toContain("Canonical: https://rout.be/.well-known/security.txt");
    const expires = /Expires: (.+)/.exec(SECURITY_TXT)?.[1] ?? "";
    expect(Date.parse(expires)).toBeGreaterThan(Date.parse("2026-12-12T00:00:00Z"));
  });
  it("zod runs jitless so no new Function TrustedScript sink exists", () => {
    expect(z.config().jitless).toBe(true);
    expect(z.object({ a: z.string() }).parse({ a: "x" })).toEqual({ a: "x" });
  });
});
