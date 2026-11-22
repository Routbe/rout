import { describe, expect, it } from "vitest";
import { redirectDocument, withRedirectBody } from "./redirect-body";

const page = (path: string, init?: RequestInit) => new Request(`https://rout.be${path}`, init);
const redirect = (status: number, location: string) => new Response(null, { status, headers: { location } });

describe("redirect bodies", () => {
  it("gives an empty /@handle 308 a static body with title and canonical", async () => {
    const res = await withRedirectBody(page("/@jdelplanche"), redirect(308, "/jdelplanche"));
    expect(res.status).toBe(308);
    expect(res.headers.get("location")).toBe("/jdelplanche");
    const html = await res.text();
    expect(html).toContain("<title>rout.be/jdelplanche | ROUT</title>");
    expect(html).toContain('<link rel="canonical" href="https://rout.be/jdelplanche">');
    expect(html).toContain('<a href="https://rout.be/jdelplanche">');
  });

  it("leaves server functions, APIs and POSTs untouched", async () => {
    for (const req of [page("/_serverFn/abc"), page("/api/x"), page("/jona", { method: "POST" })]) {
      const res = await withRedirectBody(req, redirect(302, "/login"));
      expect(await res.text()).toBe("");
    }
  });

  it("keeps an existing body and non-redirect responses", async () => {
    const withBody = new Response("moved", { status: 301, headers: { location: "/x" } });
    expect(await (await withRedirectBody(page("/a"), withBody)).text()).toBe("moved");
    const ok = new Response("hi", { status: 200 });
    expect(await withRedirectBody(page("/a"), ok)).toBe(ok);
  });

  it("escapes the target", () => {
    expect(redirectDocument('https://rout.be/a"><script>')).not.toContain("<script>");
  });
});
