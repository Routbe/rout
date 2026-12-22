import * as React from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SvgMarkup, svgMarkupToReact } from "./SvgMarkup";
import { FRAMES, applyFrameTweaks } from "./QRFrames";
import { ARTISTIC_PATTERNS, artisticQrSvg } from "@/lib/artistic-patterns";
import { LOGO_INNER } from "@/lib/brand/logo";

function render(markup: string): string {
  return renderToString(<SvgMarkup markup={markup} />);
}

describe("SvgMarkup", () => {
  it("renders every frame the generator produces, label included", () => {
    expect(FRAMES.length).toBeGreaterThan(20);
    for (const frame of FRAMES) {
      const svg = applyFrameTweaks(
        frame.render({ color: "#111111", bg: "#ffffff", label: "SCAN & <ME>" }),
        { stroke: 1.5, radius: 1.2, labelShift: 4 },
      );
      const html = render(svg);
      expect(html, frame.id).toContain("<svg");
      expect(html, frame.id).toContain('viewBox="0 0 400 500"');
      // The label is text, entity-decoded then React-escaped.
      expect(html, frame.id).toContain("SCAN &amp; &lt;ME&gt;");
      expect(html, frame.id).not.toContain("<script");
    }
  });

  it("renders every artistic QR style, filters included", () => {
    const bits = Array.from({ length: 21 }, (_, y) =>
      Array.from({ length: 21 }, (_, x) => ((x * 7 + y * 13) % 3 === 0 ? "1" : "0")).join(""),
    );
    for (const pattern of ARTISTIC_PATTERNS) {
      const svg = artisticQrSvg({
        bits,
        style: pattern.id,
        fgColor: "#111111",
        outerCornerStyle: "square",
        innerCornerStyle: "square",
        bgColor: "transparent",
        flourishes: pattern.id === "calligraphy",
        margin: 4,
        size: 1000,
        uid: "preview",
      });
      const html = render(svg);
      expect(html, pattern.id).toContain("<svg");
      expect(html, pattern.id).toContain("<path");
      expect(html, pattern.id).not.toContain("<script");
    }
  });

  it("renders the brand logo fragment", () => {
    const html = render(LOGO_INNER);
    expect(html).toContain("<path");
    expect(html).toContain("transform=");
  });

  it("drops script, event handlers, style and foreign content", () => {
    const html = render(
      `<svg viewBox="0 0 10 10" onload="alert(1)"><script>alert(2)</script>` +
        `<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">x</div></foreignObject>` +
        `<rect x="0" y="0" width="10" height="10" fill="#fff" style="fill:red" onclick="alert(3)"/>` +
        `<a href="javascript:alert(4)"><circle cx="5" cy="5" r="2"/></a>` +
        `<animate attributeName="href" values="javascript:alert(5)"/></svg>`,
    );
    expect(html).toContain("<rect");
    expect(html).not.toContain("alert");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("foreignObject");
    expect(html).not.toContain("style=");
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain("<animate");
    // The <a> wrapper is not allowlisted, so its subtree goes with it.
    expect(html).not.toContain("<circle");
  });

  it("keeps same-document references, drops external ones", () => {
    const html = render(
      `<svg viewBox="0 0 10 10"><defs><mask id="m"><rect width="10" height="10" fill="#fff"/></mask></defs>` +
        `<rect width="10" height="10" mask="url(#m)" fill="url(https://evil.example/x)"/>` +
        `<use href="#m"/><use href="https://evil.example/sprite.svg#x"/>` +
        `<image href="data:image/png;base64,AAA" width="4" height="4"/>` +
        `<image href="https://evil.example/x.png" width="4" height="4"/></svg>`,
    );
    expect(html).toContain('mask="url(#m)"');
    expect(html).toContain('href="#m"');
    expect(html).toContain("data:image/png;base64,AAA");
    expect(html).not.toContain("evil.example");
  });

  it("fails closed on malformed markup instead of rendering it", () => {
    for (const bad of [
      `<svg><rect></svg>`,
      `<svg><rect width=10 /></svg>`,
      `<svg><rect width="10></rect></svg>`,
      `</svg>`,
      `<svg><!DOCTYPE svg [<!ENTITY x "y">]></svg>`,
    ]) {
      expect(svgMarkupToReact(bad), bad).toBeNull();
      expect(render(bad), bad).toBe("");
    }
  });

  it("a colour that breaks out of its attribute cannot smuggle elements", () => {
    // FrameLibrary passes user colours into the generator unescaped;
    // the parser boundary must keep the result inert either way.
    const frame = FRAMES[0]!;
    const svg = frame.render({
      color: `#fff"/><script>alert(1)</script><rect fill="`,
      bg: "#ffffff",
      label: "SCAN",
    });
    const html = render(svg);
    expect(html).not.toContain("<script");
    expect(html).not.toContain("alert(1)</script>");
  });
});
