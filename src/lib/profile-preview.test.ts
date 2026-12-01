import { expect, it } from "vitest";
import { profilePreviewPath } from "./profile-preview";
import { canonicalLinks, donateJsonLd, profileJsonLd, profileSocialMeta } from "./social-meta";
it("separates same-named root and alias share images", () => {
  expect(profilePreviewPath("anna")).toBe("/api/public/og/anna.png");
  expect(profilePreviewPath("anna", "alias")).toBe("/api/public/og/anna.png?space=alias");
});
it("alias social metadata requests the alias namespace", () => {
  const meta = profileSocialMeta({ handle: "anna", locale: "nl", space: "alias" });
  expect(meta.find(m => "property" in m && m.property === "og:image")?.content).toBe("https://rout.be/api/public/og/anna.png?space=alias");
});

it("canonical and social URLs keep functional parameters but drop trackers", () => {
  expect(canonicalLinks("/anna/booking/?event=e1&utm_source=qr&start=s1")).toEqual([
    { rel: "canonical", href: "https://rout.be/anna/booking?event=e1&start=s1" },
  ]);
  const meta = profileSocialMeta({ handle: "anna", locale: "nl", url: "https://rout.be/anna?fbclid=ad&lang=nl" });
  expect(meta.find(m => "property" in m && m.property === "og:url")?.content).toBe("https://rout.be/anna?lang=nl");
});

it("JSON-LD public links drop trackers as well", () => {
  const profile = profileJsonLd({ handle: "anna", url: "https://rout.be/anna?mc_cid=ad&lang=nl" });
  expect(profile[0]?.children).toContain("https://rout.be/anna?lang=nl");
  expect(profile[0]?.children).not.toContain("mc_cid");
  const donate = donateJsonLd({ handle: "anna", url: "https://rout.be/anna/tip?ref=ad" });
  expect(donate[0]?.children).toContain("https://rout.be/anna/tip");
  expect(donate[0]?.children).not.toContain("ref=ad");
});