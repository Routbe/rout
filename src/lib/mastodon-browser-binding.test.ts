import { describe, expect, it } from "vitest";
import {
  clearMastodonBrowserBindingCookie,
  mastodonBrowserBindingCookie,
  mastodonBrowserBindingFromRequest,
  mastodonBrowserBindingMatches,
} from "./mastodon-browser-binding";

const own = "123e4567-e89b-42d3-a456-426614174000";
const other = "123e4567-e89b-42d3-a456-426614174001";

describe("Mastodon browser binding", () => {
  it("sets a host-only, HttpOnly, Secure, SameSite=Lax cookie for ten minutes", () => {
    const cookie = mastodonBrowserBindingCookie(own);
    expect(cookie).toContain("__Host-rout_mastodon_oauth=");
    expect(cookie).toContain("Path=/");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("Max-Age=600");
  });

  it("accepts only the callback from the browser that started this auth request", () => {
    const request = new Request("https://rout.be/auth/mastodon/callback", {
      headers: { cookie: `other=1; __Host-rout_mastodon_oauth=${own}` },
    });
    const actual = mastodonBrowserBindingFromRequest(request);
    expect(mastodonBrowserBindingMatches(own, actual)).toBe(true);
    expect(mastodonBrowserBindingMatches(other, actual)).toBe(false);
    expect(mastodonBrowserBindingMatches(own, "")).toBe(false);
  });

  it("clears the binding after the callback", () => {
    expect(clearMastodonBrowserBindingCookie()).toContain("Max-Age=0");
  });
});
