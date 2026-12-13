import { describe, expect, it } from "vitest";
import { originRedirect, robotsTagFor, withEdgeHeaders, hstsValue } from "./response-edge";
import robots from "@/content/seo/robots.txt?raw";

const req = (url: string, h: Record<string, string> = {}) => new Request(url, { headers: h });

describe("response edge", () => {
  it("www and http go to https://rout.be", () => {
    expect(originRedirect(req("https://www.rout.be/x?a=1"))).toBe("https://rout.be/x?a=1");
    expect(originRedirect(req("http://rout.be/x"))).toBe("https://rout.be/x");
  });
  it("strips trailing slash but not on / or /api", () => {
    expect(originRedirect(req("https://rout.be/pricing/"))).toBe("https://rout.be/pricing");
    expect(originRedirect(req("https://rout.be/"))).toBeNull();
    expect(originRedirect(req("https://rout.be/api/x/"))).toBeNull();
    expect(originRedirect(req("https://rout.be/pricing"))).toBeNull();
  });
  it("ignores an untrusted forwarded host during normalization", () => {
    expect(originRedirect(req("https://rout.be/pricing/?utm_source=x", { "x-forwarded-host": "evil.example", "x-forwarded-proto": "https" })))
      .toBe("https://rout.be/pricing");
  });
  it("accepts only http or https forwarded protocols", () => {
    expect(originRedirect(req("https://rout.be/pricing/", { "x-forwarded-proto": "javascript" })))
      .toBe("https://rout.be/pricing");
  });
  it("noindex for private prefixes and 404", () => {
    expect(robotsTagFor("/u/abc", 200)).toBe("noindex, nofollow");
    expect(robotsTagFor("/admin", 200)).toBe("noindex, nofollow");
    expect(robotsTagFor("/pricing", 404)).toBe("noindex, nofollow");
    expect(robotsTagFor("/pricing", 200)).toBeNull();
    expect(robotsTagFor("/user", 200)).toBeNull();
  });
  it("does not let forwarded host change an approved production redirect", () => {
    expect(originRedirect(req("https://rout.be/pricing/?a=1", { "x-forwarded-host": "attacker.example" })))
      .toBe("https://rout.be/pricing?a=1");
    expect(originRedirect(req("https://rout.be/pricing/?a=1", { "x-forwarded-host": "attacker.rout.be" })))
      .toBe("https://rout.be/pricing?a=1");
  });
  it("HSTS preload value on every https response", () => {
    const r = withEdgeHeaders(req("https://rout.be/pricing"), new Response("x"));
    expect(r.headers.get("strict-transport-security")).toBe(hstsValue());
    expect(r.headers.get("strict-transport-security")).toContain("preload");
  });
  it("robots.txt excludes private areas", () => {
    for (const p of ["/u/", "/admin/", "/auth/", "/api/"]) expect(robots).toContain(`Disallow: ${p}`);
  });
});

describe("admin build robots stamp", () => {
  it("every status and path carries noindex, nofollow, noarchive", () => {
    for (const [url, status] of [
      ["https://rout.dlp.li/admin", 200],
      ["https://rout.dlp.li/auth/sign-in", 200],
      ["https://rout.dlp.li/", 302],
      ["https://rout.dlp.li/assets/app.js", 200],
      ["https://rout.dlp.li/nope", 404],
      ["https://rout.dlp.li/admin", 500],
      ["https://admin-abc.vercel.app/admin", 421],
    ] as const) {
      const r = withEdgeHeaders(req(url), new Response("x", { status }), { mode: "admin" });
      expect(r.headers.get("x-robots-tag"), `${url} ${status}`).toBe("noindex, nofollow, noarchive");
    }
  });
  it("overrides a route-level indexable tag, keeps hardening headers", () => {
    const r = withEdgeHeaders(
      req("https://rout.dlp.li/admin"),
      new Response("x", { headers: { "x-robots-tag": "index, follow" } }),
      { mode: "admin", nonce: "abcDEF123-_xyz" },
    );
    expect(r.headers.get("x-robots-tag")).toBe("noindex, nofollow, noarchive");
    expect(r.headers.get("content-security-policy")).toContain("require-trusted-types-for 'script'");
    expect(r.headers.get("content-security-policy")).toContain("script-src 'nonce-abcDEF123-_xyz' 'strict-dynamic'");
    expect(r.headers.get("strict-transport-security")).toContain("preload");
    expect(r.headers.get("x-frame-options")).toBe("DENY");
  });
  it("public mode keeps its existing robots behaviour", () => {
    expect(robotsTagFor("/pricing", 200, "public")).toBeNull();
    expect(robotsTagFor("/admin", 200, "public")).toBe("noindex, nofollow");
    expect(robotsTagFor("/pricing", 200, "admin")).toBe("noindex, nofollow, noarchive");
  });
});
