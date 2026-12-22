import { describe, expect, it } from "vitest";
import { shikiTokenModel } from "./shiki-style";

describe("shikiTokenModel", () => {
  it("turns token styles into classes with CSSOM declarations, text stays text", () => {
    const model = shikiTokenModel({
      rootStyle:
        "--shiki-light:#24292e;--shiki-dark:#e1e4e8;--shiki-light-bg:#fff;--shiki-dark-bg:#24292e",
      tokens: [
        [
          {
            content: "const",
            htmlStyle: { "--shiki-light": "#D73A49", "--shiki-dark": "#F97583" },
          },
          { content: " ", htmlStyle: { "--shiki-light": "#24292E", "--shiki-dark": "#E1E4E8" } },
          {
            content: "x",
            htmlStyle: { "--shiki-light": "#D73A49", "--shiki-dark": "#F97583" },
          },
          { content: '"<script>"', htmlStyle: { "--shiki-light": "#032F62" } },
        ],
        [{ content: "let" }],
      ],
    });
    // Root declarations registered for the <pre>.
    expect(model.rootClassName).toBeTruthy();
    expect(model.styles.get(model.rootClassName!)).toContainEqual({
      name: "--shiki-light-bg",
      value: "#fff",
    });
    // Same declaration block, same class; content is data, never markup.
    const [line] = model.lines;
    expect(line![0]!.className).toBe(line![2]!.className);
    expect(line![0]!.className).not.toBe(line![1]!.className);
    expect(model.styles.get(line![0]!.className!)).toEqual([
      { name: "--shiki-light", value: "#D73A49" },
      { name: "--shiki-dark", value: "#F97583" },
    ]);
    expect(line![3]!.content).toBe('"<script>"');
    expect(model.lines[1]).toEqual([{ content: "let", className: undefined }]);
  });

  it("merges neighbouring tokens that share a class", () => {
    const model = shikiTokenModel({
      tokens: [
        [
          { content: "a", htmlStyle: { "--shiki-light": "#000" } },
          { content: "b", htmlStyle: { "--shiki-light": "#000" } },
          { content: "c", htmlStyle: { "--shiki-light": "#fff" } },
        ],
      ],
    });
    expect(model.lines[0]!.map((t) => t.content)).toEqual(["ab", "c"]);
  });

  it("keeps font-style/weight declarations and drops anything else", () => {
    const model = shikiTokenModel({
      tokens: [
        [
          {
            content: "x",
            htmlStyle: {
              "--shiki-light": "#000",
              "font-style": "italic",
              position: "fixed",
              "--evil": "red",
            },
          },
        ],
      ],
    });
    const className = model.lines[0]![0]!.className!;
    expect(model.styles.get(className)).toEqual([
      { name: "--shiki-light", value: "#000" },
      { name: "font-style", value: "italic" },
    ]);
  });

  it("drops declarations whose values cannot be proven safe", () => {
    const model = shikiTokenModel({
      rootStyle: "--shiki-light:red}</style><script>alert(1)</script>",
      tokens: [[{ content: "x", htmlStyle: { "--shiki-light": "red}</style>" } }]],
    });
    expect(model.rootClassName).toBeUndefined();
    expect(model.lines[0]![0]!.className).toBeUndefined();
    expect(model.styles.size).toBe(0);
  });
});
