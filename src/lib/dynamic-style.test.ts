import { describe, expect, it } from "vitest";
import { declarationsToCss, sanitizeCssValue, styleDeclarations } from "@/shared/lib/dynamic-style";

describe("styleDeclarations", () => {
  it("converts camelCase, vendor prefixes and custom properties", () => {
    expect(
      styleDeclarations({
        backgroundColor: "#123456",
        WebkitMaskImage: 'url("https://example.com/m.svg")',
        msTransform: "rotate(1deg)",
        ["--sidebar-width" as string]: "16rem",
      } as React.CSSProperties),
    ).toEqual([
      { name: "background-color", value: "#123456" },
      { name: "-webkit-mask-image", value: 'url("https://example.com/m.svg")' },
      { name: "-ms-transform", value: "rotate(1deg)" },
      { name: "--sidebar-width", value: "16rem" },
    ]);
  });

  it("adds px to dimensional numbers and keeps unitless numbers bare", () => {
    expect(
      declarationsToCss(
        styleDeclarations({ width: 96, opacity: 0.5, order: 2, zIndex: 3, flexShrink: 0 }),
      ),
    ).toBe("width:96px;opacity:0.5;order:2;z-index:3;flex-shrink:0");
  });

  it("skips empty values like React does", () => {
    expect(
      styleDeclarations({ color: undefined, background: "", borderColor: null } as never),
    ).toEqual([]);
    expect(styleDeclarations(undefined)).toEqual([]);
    expect(styleDeclarations(false)).toEqual([]);
  });

  it("keeps gradients, var(), env() and quoted data-image urls intact", () => {
    const background =
      'url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\'%3E%3C/svg%3E"), linear-gradient(91deg, #7DF3C4 0%, #2EE59D 100%)';
    expect(sanitizeCssValue(background)).toBe(background);
    expect(sanitizeCssValue("var(--tp)")).toBe("var(--tp)");
    expect(sanitizeCssValue("max(env(safe-area-inset-top), 1rem)")).toBe(
      "max(env(safe-area-inset-top), 1rem)",
    );
    expect(sanitizeCssValue("'SFMono-Regular', Menlo, monospace")).toBe(
      "'SFMono-Regular', Menlo, monospace",
    );
    expect(sanitizeCssValue("0 14px 8px 0 rgba(64, 64, 64, 0.04)")).toBe(
      "0 14px 8px 0 rgba(64, 64, 64, 0.04)",
    );
  });

  it("drops values that could break out of the declaration or the style element", () => {
    for (const value of [
      "red; background: url(https://evil.example/x)",
      "red}</style><script>alert(1)</script>",
      "</style>",
      "red !important",
      "red!important",
      "expression(alert(1))",
      "url(javascript:alert(1))",
      'url("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")',
      "url(//evil.example/x.png)",
      "red /* comment */",
      "rgb(1,2,3",
      '"unterminated',
      "red\\3b background:blue",
    ]) {
      expect(sanitizeCssValue(value), value).toBeNull();
    }
  });

  it("drops only the offending declaration, keeping its neighbours", () => {
    expect(
      declarationsToCss(
        styleDeclarations({ color: "red;position:fixed", background: "#fff" }),
      ),
    ).toBe("background:#fff");
  });
});
