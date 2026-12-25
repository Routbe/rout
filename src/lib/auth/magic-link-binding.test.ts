// @vitest-environment node
import { describe, expect, it } from "vitest";
import {
  bindMagicLinkUrl,
  mintMlCodeProof,
  ML_BINDING_MAX_NONCES,
  mlBindingCookie,
  mlBindingNonceFromRequest,
  mlBindingNoncesFromRequest,
  mlBindingTag,
  newMlBindingNonce,
  rotateMlBinding,
  verifyMlBinding,
  verifyMlCodeProof,
} from "./magic-link-binding.server";

const SECRET = "test-secret-that-is-long-enough-for-hmac";
const TOKEN = "AbC123xYz-_.~tokenValue0123456789";

describe("ml_binding cookie", () => {
  it("is HttpOnly, Secure, SameSite=Lax, auth-scoped and short-lived", () => {
    const cookie = mlBindingCookie(newMlBindingNonce());
    expect(cookie).toContain("ml_binding=");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Path=/api/auth");
    expect(cookie).toContain("Max-Age=900");
  });

  it("nonces are 32 random bytes, unique per request", () => {
    const a = newMlBindingNonce();
    const b = newMlBindingNonce();
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a).not.toBe(b);
  });

  it("rotation puts the fresh nonce first, keeps other cookies and the body", async () => {
    const nonce = newMlBindingNonce();
    const previous = newMlBindingNonce();
    const req = new Request("https://rout.be/api/auth/sign-in/magic-link", {
      method: "POST",
      headers: { cookie: `session=abc; ml_binding=${previous}; theme=dark`, "content-type": "application/json" },
      body: JSON.stringify({ email: "member@example.be" }),
    });
    const { request: injected, setCookie } = await rotateMlBinding(req, nonce);
    // Issuance tags with the newest nonce; the previous one survives
    // behind it so its mailed link is not orphaned.
    expect(mlBindingNonceFromRequest(injected)).toBe(nonce);
    expect(mlBindingNoncesFromRequest(injected)).toEqual([nonce, previous]);
    expect(setCookie).toContain(`ml_binding=${nonce}.${previous};`);
    expect(injected.headers.get("cookie")).toContain("session=abc");
    expect(injected.headers.get("cookie")).toContain("theme=dark");
    expect(injected.headers.get("cookie")!.match(/ml_binding=/g)).toHaveLength(1);
    expect(await injected.text()).toBe(JSON.stringify({ email: "member@example.be" }));
  });

  it("rotation never orphans an earlier link, even when later requests send no mail", async () => {
    // Request 1 mails a link bound to nonce1. Requests 2..n may be
    // refused downstream (bot check, cap, no account) — the cookie
    // still rotates — yet link 1 must stay redeemable in this browser.
    let cookie = "";
    const nonces: string[] = [];
    for (let i = 0; i < ML_BINDING_MAX_NONCES; i++) {
      const nonce = newMlBindingNonce();
      nonces.push(nonce);
      const req = new Request("https://rout.be/api/auth/sign-in/magic-link", {
        method: "POST",
        headers: cookie ? { cookie } : {},
        body: "{}",
      });
      const rotated = await rotateMlBinding(req, nonce);
      cookie = rotated.setCookie.split(";")[0]!;
    }
    const browser = new Request("https://rout.be/api/auth/magic-link/verify", {
      headers: { cookie },
    });
    const kept = mlBindingNoncesFromRequest(browser);
    expect(kept).toHaveLength(ML_BINDING_MAX_NONCES);
    for (const nonce of nonces) {
      expect(verifyMlBinding(SECRET, TOKEN, kept, mlBindingTag(SECRET, TOKEN, nonce))).toBe(true);
    }
    // One more rotation drops only the oldest slot, nothing else.
    const extra = newMlBindingNonce();
    const { setCookie } = await rotateMlBinding(browser, extra);
    const after = mlBindingNoncesFromRequest(
      new Request("https://rout.be/", { headers: { cookie: setCookie.split(";")[0]! } }),
    );
    expect(after[0]).toBe(extra);
    expect(after).not.toContain(nonces[0]);
    expect(after).toContain(nonces[1]);
  });

  it("a legacy single-nonce cookie still parses and verifies", () => {
    const nonce = newMlBindingNonce();
    const req = new Request("https://rout.be/", { headers: { cookie: `ml_binding=${nonce}` } });
    expect(mlBindingNoncesFromRequest(req)).toEqual([nonce]);
    expect(verifyMlBinding(SECRET, TOKEN, mlBindingNoncesFromRequest(req), mlBindingTag(SECRET, TOKEN, nonce))).toBe(true);
  });

  it("malformed or absent cookies read as no binding", () => {
    expect(mlBindingNonceFromRequest(new Request("https://rout.be/"))).toBeNull();
    expect(
      mlBindingNonceFromRequest(
        new Request("https://rout.be/", { headers: { cookie: "ml_binding=short" } }),
      ),
    ).toBeNull();
    // Malformed entries in a multi-nonce cookie are dropped, valid
    // neighbours still count.
    const nonce = newMlBindingNonce();
    const mixed = new Request("https://rout.be/", {
      headers: { cookie: `ml_binding=short.${nonce}.also!bad` },
    });
    expect(mlBindingNoncesFromRequest(mixed)).toEqual([nonce]);
  });
});

describe("binding tag verification", () => {
  it("accepts the tag issued to this browser for this token", () => {
    const nonce = newMlBindingNonce();
    const tag = mlBindingTag(SECRET, TOKEN, nonce);
    expect(verifyMlBinding(SECRET, TOKEN, nonce, tag)).toBe(true);
  });

  it("refuses a scanner/forwarded link: right tag, wrong or no cookie", () => {
    const nonce = newMlBindingNonce();
    const tag = mlBindingTag(SECRET, TOKEN, nonce);
    expect(verifyMlBinding(SECRET, TOKEN, newMlBindingNonce(), tag)).toBe(false);
    expect(verifyMlBinding(SECRET, TOKEN, null, tag)).toBe(false);
  });

  it("refuses a stripped, forged or transplanted tag", () => {
    const nonce = newMlBindingNonce();
    expect(verifyMlBinding(SECRET, TOKEN, nonce, null)).toBe(false);
    expect(verifyMlBinding(SECRET, TOKEN, nonce, "A".repeat(43))).toBe(false);
    const otherTokenTag = mlBindingTag(SECRET, "other-token-value-0123456789", nonce);
    expect(verifyMlBinding(SECRET, TOKEN, nonce, otherTokenTag)).toBe(false);
    const tag = mlBindingTag(SECRET, TOKEN, nonce);
    expect(verifyMlBinding("another-secret-entirely-0123456789", TOKEN, nonce, tag)).toBe(false);
  });

  it("bindMagicLinkUrl tags the mailed URL and leaves unbound requests untagged", () => {
    const nonce = newMlBindingNonce();
    const url = "https://rout.be/api/auth/magic-link/verify?" + new URLSearchParams({ token: TOKEN, callbackURL: "/dashboard" });
    const bound = new URL(bindMagicLinkUrl(SECRET, url, nonce));
    expect(bound.searchParams.get("bind")).toBe(mlBindingTag(SECRET, TOKEN, nonce));
    expect(bound.searchParams.get("token")).toBe(TOKEN);
    expect(bindMagicLinkUrl(SECRET, url, null)).toBe(url);
  });
});

describe("code-proof assertion (cross-device path)", () => {
  const NOW = 1_800_000_000;

  it("accepts a fresh proof for this token only", () => {
    const proof = mintMlCodeProof(SECRET, TOKEN, NOW);
    expect(verifyMlCodeProof(SECRET, TOKEN, proof, NOW + 30)).toBe(true);
    expect(verifyMlCodeProof(SECRET, "other-token-value-0123456789", proof, NOW + 30)).toBe(false);
  });

  it("refuses expired, far-future, forged and missing proofs", () => {
    const proof = mintMlCodeProof(SECRET, TOKEN, NOW);
    expect(verifyMlCodeProof(SECRET, TOKEN, proof, NOW + 121)).toBe(false);
    expect(verifyMlCodeProof(SECRET, TOKEN, proof, NOW - 10_000)).toBe(false);
    expect(verifyMlCodeProof(SECRET, TOKEN, `${NOW + 60}.${"A".repeat(43)}`, NOW)).toBe(false);
    expect(verifyMlCodeProof(SECRET, TOKEN, null, NOW)).toBe(false);
    expect(verifyMlCodeProof(SECRET, TOKEN, "garbage", NOW)).toBe(false);
  });

  it("a binding tag is not a code proof and vice versa (domain separation)", () => {
    const nonce = newMlBindingNonce();
    const tag = mlBindingTag(SECRET, TOKEN, nonce);
    expect(verifyMlCodeProof(SECRET, TOKEN, tag, NOW)).toBe(false);
    const proof = mintMlCodeProof(SECRET, TOKEN, NOW);
    expect(verifyMlBinding(SECRET, TOKEN, nonce, proof)).toBe(false);
  });
});
