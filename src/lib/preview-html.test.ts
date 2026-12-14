import { describe, expect, it } from "vitest";
import { rewritePreviewHtml } from "./preview-html";

describe("rewritePreviewHtml", () => {
  it("rewrites style attributes to data-rstyle indexes and lifts style elements", () => {
    const { html, styles, css } = rewritePreviewHtml(
      '<html><head><style>.x{color:red}</style></head><body style="margin:0;padding:4px"><table style="border-collapse:collapse"><tr><td style=\'font-family:Arial,sans-serif;color:#111\'>hi</td></tr></table></body></html>',
    );
    expect(html).not.toContain(" style=");
    expect(html).not.toContain("<style");
    expect(css).toBe(".x{color:red}");
    expect(styles).toEqual([
      [
        { name: "margin", value: "0" },
        { name: "padding", value: "4px" },
      ],
      [{ name: "border-collapse", value: "collapse" }],
      [
        { name: "font-family", value: "Arial,sans-serif" },
        { name: "color", value: "#111" },
      ],
    ]);
    expect(html).toContain('data-rstyle="0"');
    expect(html).toContain('data-rstyle="2"');
  });

  it("removes nested style elements that splice into a new one", () => {
    const { html } = rewritePreviewHtml(
      "<p>a</p><sty<style>.x{color:red}</style>le>.y{color:blue}</style><p>b</p>",
    );
    expect(html).not.toContain("<style");
    expect(html).toContain("<p>a</p>");
    expect(html).toContain("<p>b</p>");
  });

  it("drops unsafe declarations", () => {
    const { styles } = rewritePreviewHtml(
      '<p style="color:red;position:fixed;background:url(javascript:alert(1))">x</p>',
    );
    expect(styles).toEqual([
      [
        { name: "color", value: "red" },
        { name: "position", value: "fixed" },
      ],
    ]);
  });
});
