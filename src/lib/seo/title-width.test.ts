import { describe, expect, it } from "vitest";
import { TITLE_MAX_PX, titlePixelWidth } from "./title-width";
import { fitPlainTitle, fitTitle, sourceMetadataIssues } from "./metadata-guard";

describe("title width in Arial 20 px", () => {
  it("measures known strings exactly", () => {
    expect(titlePixelWidth("ROUT")).toBe(54.56); // R722 O778 U722 T611 = 2833 units
    expect(titlePixelWidth(" | ROUT")).toBe(70.88);
    expect(titlePixelWidth("iiii")).toBe(17.76);
    expect(titlePixelWidth("WWWW")).toBe(75.52);
  });
  it("measures accents as their base letter and wide characters as 1 em", () => {
    expect(titlePixelWidth("é")).toBe(titlePixelWidth("e"));
    expect(titlePixelWidth("Ü")).toBe(titlePixelWidth("U"));
    expect(titlePixelWidth("ａ")).toBe(20);
  });
  it("caps titles at 580 px", () => {
    expect(TITLE_MAX_PX).toBe(580);
  });
  it("a 60-character title of wide capitals is refused for width", () => {
    const title = `${"W".repeat(53)} | ROUT`;
    expect(title.length).toBe(60);
    expect(sourceMetadataIssues(title, "x".repeat(130)).some((i) => i.message.includes("px wide"))).toBe(true);
  });
  it("fitTitle shortens until the title fits 580 px", () => {
    const fitted = fitTitle("MMMMM WWWWW MMMMM WWWWW MMMMM WWWWW MMMMM WWWWW MMMMM");
    expect(titlePixelWidth(fitted)).toBeLessThanOrEqual(580);
    expect(fitted.endsWith(" | ROUT")).toBe(true);
    expect(titlePixelWidth(fitPlainTitle("WWWWW ".repeat(10)))).toBeLessThanOrEqual(580);
  });
  it("leaves a narrow title untouched", () => {
    expect(fitTitle("Privacy")).toBe("Privacy | ROUT");
  });
});
