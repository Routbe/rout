// ROUT / Delplanche — edge header assertions (staging only).
// EDGE_BASE_URL must be set explicitly; there is no production default.
import { test, expect } from "@playwright/test";

const base = process.env.EDGE_BASE_URL;
test.skip(!base, "BLOCKED: EDGE_BASE_URL unset");

test("apex security headers + CORP same-origin, no cookie/server", async ({ request }) => {
  const res = await request.get(`${base}/`);
  expect(res.status()).toBe(200);
  const h = res.headers();
  expect(h["strict-transport-security"]).toContain("max-age=63072000");
  expect(h["content-security-policy"]).toContain("default-src 'none'");
  expect(h["cross-origin-resource-policy"]).toBe("same-origin");
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["server"]).toBeUndefined();
  expect(h["set-cookie"]).toBeUndefined();
});

test("og asset CORP cross-origin", async ({ request }) => {
  const res = await request.get(`${base}/og/default.png`);
  expect(res.headers()["cross-origin-resource-policy"]).toBe("cross-origin");
});

test("www 308 to apex with HSTS on the redirect", async ({ request }) => {
  const www = base!.replace("://", "://www.");
  const res = await request.get(`${www}/`, { maxRedirects: 0 });
  expect(res.status()).toBe(308);
  expect(res.headers()["location"]).toContain(base!.replace("https://", ""));
  expect(res.headers()["strict-transport-security"]).toContain("max-age=");
});
