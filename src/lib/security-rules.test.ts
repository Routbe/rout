import { describe, expect, it } from "vitest";
import { redirectUriSchema, clientSchema } from "@/lib/oauth/console-schemas";
import {
  hashClientSecret,
  verifyClientSecret,
  generateClientSecret,
} from "@/lib/oauth/client-secret";
import {
  evaluateOtp,
  OTP_TTL_MS,
  OTP_MAX_ATTEMPTS,
  normalizePhone,
  generateOtp,
} from "@/lib/phone/otp-rules";
import { decideRateLimit, tooManyRequests } from "@/shared/lib/rate-limit-rules";
import { securityHeaders, sessionCookieProblems } from "@/lib/security-headers";

describe("redirect URIs", () => {
  it("accepts https and localhost http", () => {
    expect(redirectUriSchema.safeParse("https://a.be/cb").success).toBe(true);
    expect(redirectUriSchema.safeParse("http://localhost:3000/cb").success).toBe(true);
  });
  it("rejects http, wildcard and fragment", () => {
    expect(redirectUriSchema.safeParse("http://a.be/cb").success).toBe(false);
    expect(redirectUriSchema.safeParse("https://*.a.be/cb").success).toBe(false);
    expect(redirectUriSchema.safeParse("https://a.be/cb#x").success).toBe(false);
  });
  it("allows at most 10", () => {
    const base = { name: "App", redirectUris: [] as string[], scopes: ["openid"] };
    const uris = (n: number) => Array.from({ length: n }, (_, i) => `https://a.be/${i}`);
    expect(clientSchema.safeParse({ ...base, redirectUris: uris(10) }).success).toBe(true);
    expect(clientSchema.safeParse({ ...base, redirectUris: uris(11) }).success).toBe(false);
  });
});

describe("client secret", () => {
  it("stores only a peppered hash and verifies it", async () => {
    const secret = generateClientSecret();
    const hash = await hashClientSecret(secret, "p".repeat(32));
    expect(hash).not.toContain(secret);
    expect(await verifyClientSecret(secret, hash, "p".repeat(32))).toBe(true);
    expect(await verifyClientSecret(secret + "x", hash, "p".repeat(32))).toBe(false);
    expect(await verifyClientSecret(secret, hash, "q".repeat(32))).toBe(false);
  });
});

describe("phone codes", () => {
  const now = 1_000_000;
  it("expire after 10 minutes", () => {
    expect(OTP_TTL_MS).toBe(600_000);
    expect(evaluateOtp({ expiresAt: now, attempts: 0, consumed: false }, now, true)).toBe(
      "expired",
    );
  });
  it("allow at most 5 attempts", () => {
    expect(OTP_MAX_ATTEMPTS).toBe(5);
    expect(evaluateOtp({ expiresAt: now + 1, attempts: 4, consumed: false }, now, true)).toBe("ok");
    expect(evaluateOtp({ expiresAt: now + 1, attempts: 5, consumed: false }, now, true)).toBe(
      "too_many_attempts",
    );
  });
  it("are 6 digits and numbers are normalized", () => {
    expect(generateOtp()).toMatch(/^\d{6}$/);
    expect(normalizePhone("+32", "0470 12 34 56")).toBe("+32470123456");
    expect(normalizePhone("+32", "12")).toBeNull();
  });
});

describe("rate limits", () => {
  it("returns 429 with Retry-After past the limit", () => {
    const rule = { limit: 3, windowSec: 60 };
    expect(decideRateLimit(3, rule, 0).ok).toBe(true);
    const d = decideRateLimit(4, rule, 10_000);
    expect(d).toEqual({ ok: false, retryAfter: 50 });
    const res = tooManyRequests(d.retryAfter);
    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBe("50");
  });
});

describe("security headers", () => {
  it("sets HSTS preload on https, COOP same-origin and same-origin framing", () => {
    const h = securityHeaders(true, "/", { nonce: "testnonce" });
    expect(h["Strict-Transport-Security"]).toBe("max-age=63072000; includeSubDomains; preload");
    expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(h["Content-Security-Policy"]).toContain("frame-ancestors 'self'");
    expect(h["Content-Security-Policy"]).not.toContain("dlp.li");
    expect(securityHeaders(false)["Strict-Transport-Security"]).toBeUndefined();
  });
  it("frame-proofs auth and settings, COEP-enforces auth only", () => {
    for (const path of [
      "/auth",
      "/auth/continue",
      "/settings",
      "/settings/security",
      "/studio",
      "/admin",
    ]) {
      const h = securityHeaders(true, path, { nonce: "n" });
      expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
      expect(h["Content-Security-Policy"]).toContain("frame-ancestors 'none'");
      expect(h["X-Frame-Options"]).toBe("DENY");
    }
    expect(securityHeaders(true, "/auth")["Cross-Origin-Embedder-Policy"]).toBe("require-corp");
    expect(securityHeaders(true, "/jan")["Cross-Origin-Embedder-Policy"]).toBeUndefined();
    expect(securityHeaders(true, "/jan")["Cross-Origin-Embedder-Policy-Report-Only"]).toContain(
      "require-corp",
    );
  });
  it("admin mode enforces COEP on every path, public mode unchanged", () => {
    for (const path of ["/", "/admin", "/admin/users", "/auth/sign-in", "/api/health", "/nope"]) {
      const h = securityHeaders(true, path, { nonce: "n", adminMode: true });
      expect(h["Cross-Origin-Embedder-Policy"], path).toBe("require-corp");
      expect(h["Cross-Origin-Embedder-Policy-Report-Only"], path).toBeUndefined();
    }
    const pub = securityHeaders(true, "/admin", { nonce: "n" });
    expect(pub["Cross-Origin-Embedder-Policy"]).toBeUndefined();
    expect(pub["Cross-Origin-Embedder-Policy-Report-Only"]).toContain("require-corp");
  });
  it("flags weak session cookies", () => {
    expect(
      sessionCookieProblems("__Host-rout_session=a; Path=/; HttpOnly; Secure; SameSite=Lax"),
    ).toEqual([]);
    expect(sessionCookieProblems("rout_session=a; Path=/")).toEqual([
      "__Host- prefix",
      "HttpOnly",
      "Secure",
      "SameSite=Lax",
    ]);
  });
});

import { decideSlidingLimit, slidingEstimate } from "@/shared/lib/rate-limit-rules";
describe("sliding window rate limit", () => {
  const rule = { limit: 10, windowSec: 60 };
  it("counts the previous window for its remaining overlap", () => {
    // 15 s into the window: 75% of the previous 8 hits still count
    expect(slidingEstimate(8, 3, 15_000, 60)).toBe(9);
  });
  it("blocks a burst across the window boundary that fixed windows allowed", () => {
    expect(decideSlidingLimit(10, 1, rule, 1_000).ok).toBe(false);
  });
  it("allows once the previous window's weight has faded", () => {
    expect(decideSlidingLimit(10, 1, rule, 59_000).ok).toBe(true);
  });
});

describe("public page CSP", () => {
  it("blocks third-party scripts and plugins on public profiles", () => {
    const csp = securityHeaders(true, "/jan")["Content-Security-Policy"] ?? "";
    expect(csp).toContain("'strict-dynamic'");
    expect(csp).not.toMatch(/script-src[^;]*\shttps:(\s|;|$)/);
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'self'");
  });
});

import {
  isSecureDocumentPath,
  secureDocumentHeaders,
  withSecureDocumentHeaders,
} from "@/lib/security-headers";
describe("/secure/* documents (rule F.1)", () => {
  it("only /secure and its sub-paths count as secure documents", () => {
    expect(isSecureDocumentPath("/secure")).toBe(true);
    expect(isSecureDocumentPath("/secure/password/set")).toBe(true);
    expect(isSecureDocumentPath("/securely")).toBe(false);
    expect(isSecureDocumentPath("/auth/sign-in")).toBe(false);
  });
  it("are cross-origin isolated, uncached and frame-proof", () => {
    const h = secureDocumentHeaders(true);
    expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(h["Cross-Origin-Embedder-Policy"]).toBe("require-corp");
    expect(h["Cache-Control"]).toBe("no-store");
    expect(h["Content-Security-Policy"]).toContain("connect-src 'self'");
    expect(h["Content-Security-Policy"]).toContain("frame-ancestors 'none'");
    expect(h["Content-Security-Policy"]).not.toContain("wasm-unsafe-eval");
  });
  it("leaves public pages without enforced COEP", () => {
    const page = new Response("x", { headers: { "content-type": "text/html" } });
    const out = withSecureDocumentHeaders(new Request("https://rout.be/jan"), page);
    expect(out.headers.get("Cross-Origin-Embedder-Policy")).toBeNull();
    const secure = withSecureDocumentHeaders(
      new Request("https://rout.be/secure/password"),
      new Response("x"),
    );
    expect(secure.headers.get("Cross-Origin-Embedder-Policy")).toBe("require-corp");
    expect(secure.headers.get("Strict-Transport-Security")).toContain("max-age");
  });
});
