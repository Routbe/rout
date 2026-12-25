import { describe, expect, it } from "vitest";
import {
  isSameOriginPost,
  magicLinkConfirmResponse,
  magicLinkFields,
  magicLinkRedeemRequest,
  magicLinkRefusalResponse,
  renderMagicLinkConfirmPage,
  submitMagicLinkConfirm,
} from "./magic-link-confirm";

const TOKEN = "AbC123xYz-_.~tokenValue0123456789";
const VERIFY = `https://rout.be/api/auth/magic-link/verify?token=${TOKEN}&callbackURL=%2Fdashboard&errorCallbackURL=%2Fauth%2Fsign-in%3Ferror%3Dlink_expired`;

function post(body: Record<string, string>, headers: Record<string, string> = {}): Request {
  return new Request("https://rout.be/api/auth/magic-link/verify", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(body).toString(),
  });
}

describe("scanner GET never redeems", () => {
  it("answers 200 HTML with a POST form, no session cookie, no redirect", async () => {
    const res = magicLinkConfirmResponse(new Request(VERIFY));
    expect(res.status).toBe(200);
    expect(res.headers.get("location")).toBeNull();
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    const html = await res.text();
    expect(html).toContain('method="post"');
    expect(html).toContain('action="/api/auth/magic-link/verify"');
    expect(html).toContain(`name="token" value="${TOKEN}"`);
    expect(html).toContain('name="callbackURL" value="/dashboard"');
  });

  it("is idempotent: repeated scanner fetches return the same page", async () => {
    const first = await magicLinkConfirmResponse(new Request(VERIFY)).text();
    for (let i = 0; i < 3; i++) {
      expect(await magicLinkConfirmResponse(new Request(VERIFY)).text()).toBe(first);
    }
  });

  it("carries no script and no external resource a rendering scanner could trigger", () => {
    const html = renderMagicLinkConfirmPage(new Request(VERIFY));
    expect(html).not.toContain("<script");
    expect(html).not.toMatch(/src=|href=/);
    expect(html).not.toContain("submit()");
  });

  it("gives invented, missing and malformed tokens no form and no oracle", async () => {
    for (const url of [
      "https://rout.be/api/auth/magic-link/verify",
      "https://rout.be/api/auth/magic-link/verify?token=short",
      'https://rout.be/api/auth/magic-link/verify?token="><script>alert(1)</script>',
    ]) {
      const res = magicLinkConfirmResponse(new Request(url));
      expect(res.status).toBe(200);
      expect(await res.text()).not.toContain("<form");
    }
  });

  it("escapes callback values instead of reflecting them as markup", () => {
    const html = renderMagicLinkConfirmPage(
      new Request(`https://rout.be/api/auth/magic-link/verify?token=${TOKEN}&callbackURL=${encodeURIComponent('"><svg onload=alert(1)>')}`),
    );
    expect(html).not.toContain("<svg");
    expect(html).toContain("&quot;&gt;&lt;svg");
  });

  it("HEAD is exactly as inert as GET: same headers, no body, no cookie", async () => {
    const get = magicLinkConfirmResponse(new Request(VERIFY));
    const head = magicLinkConfirmResponse(new Request(VERIFY, { method: "HEAD" }));
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    expect(head.headers.get("set-cookie")).toBeNull();
    expect(head.headers.get("location")).toBeNull();
    expect(head.headers.get("content-type")).toBe(get.headers.get("content-type"));
    expect(head.headers.get("cache-control")).toBe("no-store");
    expect(Number(head.headers.get("content-length"))).toBe(
      new TextEncoder().encode(await get.text()).length,
    );
    // A HEAD can never become a redemption request either.
    expect(await magicLinkRedeemRequest(new Request(VERIFY, { method: "HEAD" }))).toBeNull();
  });

  it("drops unknown query fields and oversized callbacks", () => {
    const fields = magicLinkFields(new URLSearchParams(`token=${TOKEN}&admin=1&callbackURL=/x`));
    expect(fields?.get("admin")).toBeNull();
    expect(fields?.get("callbackURL")).toBe("/x");
    expect(magicLinkFields(new URLSearchParams(`token=${TOKEN}&callbackURL=${"a".repeat(2049)}`))).toBeNull();
  });
});

describe("only a same-origin POST redeems", () => {
  it("rewrites a same-origin form POST to the GET Better Auth registers", async () => {
    const redeem = await magicLinkRedeemRequest(
      post({ token: TOKEN, callbackURL: "/dashboard" }, { origin: "https://rout.be", cookie: "rout_tour_draft=abc" }),
    );
    expect(redeem?.request.method).toBe("GET");
    const url = new URL(redeem!.request.url);
    expect(url.pathname).toBe("/api/auth/magic-link/verify");
    expect(url.searchParams.get("token")).toBe(TOKEN);
    expect(url.searchParams.get("callbackURL")).toBe("/dashboard");
    expect(redeem?.request.headers.get("cookie")).toBe("rout_tour_draft=abc");
    expect(redeem?.request.headers.get("content-type")).toBeNull();
    expect(redeem?.token).toBe(TOKEN);
    expect(redeem?.bind).toBeNull();
    expect(redeem?.proof).toBeNull();
  });

  it("accepts Sec-Fetch-Site: same-origin when Origin is absent", async () => {
    expect(await magicLinkRedeemRequest(post({ token: TOKEN }, { "sec-fetch-site": "same-origin" }))).not.toBeNull();
  });

  it("accepts an opaque Origin: null when the browser attests same-origin", async () => {
    // Form navigation from a no-referrer document: Origin serialises as
    // "null" while Sec-Fetch-Site still says same-origin (boot e2e proof).
    const req = post({ token: TOKEN }, { origin: "null", "sec-fetch-site": "same-origin" });
    expect(isSameOriginPost(req)).toBe(true);
    expect(await magicLinkRedeemRequest(req)).not.toBeNull();
  });

  it("refuses cross-site, same-site and headerless POSTs (login-CSRF / scanner replay)", async () => {
    expect(await magicLinkRedeemRequest(post({ token: TOKEN }, { origin: "https://evil.example" }))).toBeNull();
    expect(await magicLinkRedeemRequest(post({ token: TOKEN }, { "sec-fetch-site": "cross-site" }))).toBeNull();
    expect(await magicLinkRedeemRequest(post({ token: TOKEN }, { "sec-fetch-site": "same-site" }))).toBeNull();
    expect(await magicLinkRedeemRequest(post({ token: TOKEN }))).toBeNull();
    expect(isSameOriginPost(post({ token: TOKEN }, { origin: "not a url" }))).toBe(false);
    // A browser-attested cross-site POST is refused even with a forged Origin.
    expect(
      await magicLinkRedeemRequest(post({ token: TOKEN }, { origin: "https://rout.be", "sec-fetch-site": "cross-site" })),
    ).toBeNull();
  });

  it("refuses a same-origin POST without a plausible token", async () => {
    expect(await magicLinkRedeemRequest(post({}, { origin: "https://rout.be" }))).toBeNull();
    expect(await magicLinkRedeemRequest(post({ token: "x" }, { origin: "https://rout.be" }))).toBeNull();
  });

  it("never turns a GET into a redemption request", async () => {
    expect(await magicLinkRedeemRequest(new Request(VERIFY))).toBeNull();
  });

  it("carries bind/proof to the gateway but strips them before Better Auth", async () => {
    const bind = "A".repeat(43);
    const proof = `1800000000.${"B".repeat(43)}`;
    const redeem = await magicLinkRedeemRequest(
      post({ token: TOKEN, bind, proof }, { origin: "https://rout.be" }),
    );
    expect(redeem?.bind).toBe(bind);
    expect(redeem?.proof).toBe(proof);
    const url = new URL(redeem!.request.url);
    expect(url.searchParams.get("bind")).toBeNull();
    expect(url.searchParams.get("proof")).toBeNull();
    expect(url.searchParams.get("token")).toBe(TOKEN);
  });

  it("confirmation page carries the bind tag as a hidden field, still no script", () => {
    const bind = "A".repeat(43);
    const html = renderMagicLinkConfirmPage(new Request(`${VERIFY}&bind=${bind}`));
    expect(html).toContain(`name="bind" value="${bind}"`);
    expect(html).not.toContain("<script");
  });

  it("drops malformed gateway fields instead of forwarding them", () => {
    const fields = magicLinkFields(
      new URLSearchParams({ token: TOKEN, bind: '"><svg>', proof: "x".repeat(200) }),
    );
    expect(fields?.get("bind")).toBeNull();
    expect(fields?.get("proof")).toBeNull();
  });
});

describe("binding refusal shape (phone without the cookie)", () => {
  it("a browser navigation gets a readable HTML page, never raw JSON", async () => {
    const req = post(
      { token: TOKEN, bind: "A".repeat(43) },
      { origin: "https://rout.be", accept: "text/html,application/xhtml+xml", "accept-language": "en" },
    );
    const res = magicLinkRefusalResponse(req, "magic_link_binding_required", "raw message");
    expect(res.status).toBe(403);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(res.headers.get("set-cookie")).toBeNull();
    const html = await res.text();
    expect(html).toContain("different browser");
    expect(html).toContain("not been used up");
    expect(html).toContain('href="/auth/sign-in"');
    expect(html).not.toContain("magic_link_binding_required");
    expect(html).not.toContain(TOKEN);
    expect(html).not.toContain("<script");
  });

  it("an API-shaped caller keeps the machine-readable code", async () => {
    const res = magicLinkRefusalResponse(
      post({ token: TOKEN }, { origin: "https://rout.be", accept: "application/json" }),
      "magic_link_binding_required",
      "raw message",
    );
    expect(res.status).toBe(403);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(await res.json()).toEqual({ code: "magic_link_binding_required", message: "raw message" });
  });
});

describe("typed-code submit fails closed without a proof", () => {
  function fakeDoc() {
    const submitted: Record<string, string>[] = [];
    const doc = {
      location: { href: "https://rout.be/auth/sign-in", assign: () => { throw new Error("must not navigate"); } },
      createElement: (tag: string) => {
        const el: Record<string, unknown> = { tag, children: [] as unknown[] };
        el.appendChild = (child: unknown) => (el.children as unknown[]).push(child);
        el.submit = () => {
          const fields: Record<string, string> = {};
          for (const child of el.children as { name: string; value: string }[]) fields[child.name] = child.value;
          submitted.push(fields);
        };
        return el;
      },
      body: { appendChild: () => undefined },
    };
    return { doc: doc as unknown as Document, submitted };
  }

  it("proof:null / malformed proof posts nothing and navigates nowhere", () => {
    const { doc, submitted } = fakeDoc();
    expect(submitMagicLinkConfirm(VERIFY, null, doc)).toBe(false);
    expect(submitMagicLinkConfirm(VERIFY, undefined, doc)).toBe(false);
    expect(submitMagicLinkConfirm(VERIFY, "not a proof!", doc)).toBe(false);
    expect(submitted).toHaveLength(0);
  });

  it("a well-formed proof posts token + proof exactly once", () => {
    const { doc, submitted } = fakeDoc();
    const proof = `1800000000.${"B".repeat(43)}`;
    expect(submitMagicLinkConfirm(VERIFY, proof, doc)).toBe(true);
    expect(submitted).toEqual([{ token: TOKEN, callbackURL: "/dashboard", errorCallbackURL: "/auth/sign-in?error=link_expired", proof }]);
  });

  it("a non-verify link is refused instead of navigated to", () => {
    const { doc, submitted } = fakeDoc();
    expect(submitMagicLinkConfirm("https://rout.be/dashboard", `1800000000.${"B".repeat(43)}`, doc)).toBe(false);
    expect(submitted).toHaveLength(0);
  });
});
