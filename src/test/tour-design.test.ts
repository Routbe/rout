import { describe, expect, it } from "vitest";
import { EMPTY_TOUR_DRAFT, LAST_TOUR_STEP, parseTourDraft, tourDesign } from "@/lib/tour-draft";

describe("tour style uses the Studio's ROUT presets", () => {
  it("a chosen preset sets the same theme, card style and prefs as the Studio button", () => {
    const d = tourDesign({ ...EMPTY_TOUR_DRAFT, preset: "cyberpunk" });
    expect(d.theme).toBe("cyberpunk");
    expect(d.cardStyle).toBe("neon");
    expect(d.prefs).toMatchObject({ wallpaperType: "gradient", wallpaperGradient: "cyber", buttonVariant: "hard", fontPairing: "mono", backgroundCustom: false });
  });

  it("unknown presets are dropped and older drafts keep their own fields", () => {
    const old = parseTourDraft({ preset: "made-up", theme: "mocha", wallpaperType: "solid", wallpaperColor: "#123456" });
    expect(old.preset).toBe("");
    const d = tourDesign(old);
    expect(d.theme).toBe("mocha");
    expect(d.cardStyle).toBe("bordered");
    expect(d.prefs).toMatchObject({ wallpaperType: "solid", wallpaperColor: "#123456" });
  });

  it("the tour has five screens and old drafts on a later step land on the last one", () => {
    expect(LAST_TOUR_STEP).toBe(4);
    expect(parseTourDraft({ step: 7 }).step).toBe(4);
  });
});
