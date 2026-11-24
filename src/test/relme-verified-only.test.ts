import { describe, expect, it } from "vitest";
import { fediverseHeadLinks } from "@/lib/fediverse-profile";
import { calendarSitemapPath } from "@/lib/sitemap-index.server";

describe('rel="me" only for proven accounts', () => {
  it("links Mastodon only when the back-link proof holds", () => {
    expect(fediverseHeadLinks({ url: "https://mastodon.social/@a", verified: true })).toEqual([{ rel: "me", href: "https://mastodon.social/@a" }]);
    expect(fediverseHeadLinks({ url: "https://mastodon.social/@a", verified: false })).toEqual([]);
  });
  it("links GitHub only for server-verified social rows", () => {
    const social = [
      { platform: "github", username: "proven", isVerified: true },
      { platform: "github", username: "typed", isVerified: false },
      { platform: "github", username: "legacy" },
    ];
    expect(fediverseHeadLinks(null, social)).toEqual([{ rel: "me", href: "https://github.com/proven" }]);
  });
});

describe("calendar sitemap", () => {
  it("lists the root booking page, never a /u/ address", () => {
    expect(calendarSitemapPath("JDelplanche")).toBe("/jdelplanche/booking");
  });
});
