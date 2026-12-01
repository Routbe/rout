import { describe, expect, it } from "vitest";
import { fediverseHeadLinks, mastodonProfileRel, socialProfileRel } from "@/lib/fediverse-profile";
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

  it("uses the same verified-only rule for visible external profile links", () => {
    expect(socialProfileRel({ platform: "github", isVerified: true })).toBe("me noopener noreferrer");
    expect(socialProfileRel({ platform: "mastodon", isVerified: true })).toBe("me noopener noreferrer");
    expect(socialProfileRel({ platform: "github", isVerified: false })).toBe("noopener noreferrer");
    expect(socialProfileRel({ platform: "instagram", isVerified: true })).toBe("noopener noreferrer");
    expect(mastodonProfileRel({ url: "https://mastodon.social/@a", verified: true })).toBe("me noopener noreferrer");
    expect(mastodonProfileRel({ url: "https://mastodon.social/@a", verified: false })).toBe("noopener noreferrer");
    expect(mastodonProfileRel({ url: "https://rout.be/@spoof", verified: true })).toBe("noopener noreferrer");
  });

  it("never turns arbitrary URLs, redirects or typed Mastodon rows into identity proofs", () => {
    const social = [
      { platform: "mastodon", username: "@typed@mastodon.social", isVerified: true },
      { platform: "github", username: "https://evil.example/redirect", isVerified: true },
      { platform: "website", username: "proven", isVerified: true },
      { platform: "github", username: "string-is-not-proof", isVerified: "true" },
    ];
    expect(fediverseHeadLinks(null, social)).toEqual([]);
    expect(fediverseHeadLinks({ url: "https://rout.be/@spoof", verified: true })).toEqual([]);
    expect(fediverseHeadLinks({ url: "https://mastodon.social/@a?next=https://evil.example", verified: true })).toEqual([]);
  });
});

describe("calendar sitemap", () => {
  it("lists the root booking page, never a /u/ address", () => {
    expect(calendarSitemapPath("JDelplanche")).toBe("/jdelplanche/booking");
  });
});
