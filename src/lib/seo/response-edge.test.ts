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
  it("HSTS preload stays off by default", () => {
    const r = withEdgeHeaders(req("https://rout.be/pricing"), new Response("x"));
    expect(r.headers.get("strict-transport-security")).toBe(hstsValue(false));
    expect(r.headers.get("strict-transport-security")).not.toContain("preload");
  });
  it("robots.txt excludes private areas", () => {
    for (const p of ["/u/", "/admin/", "/auth/", "/api/"]) expect(robots).toContain(`Disallow: ${p}`);
  });
});
