import { describe, expect, it } from "vitest";
import { rewriteShikiHtml } from "./shiki-style";

describe("rewriteShikiHtml", () => {
  it("turns token style attributes into classes with CSSOM declarations", () => {
    const { html, styles } = rewriteShikiHtml(
      '<pre class="shiki shiki-themes" style="--shiki-light:#24292e;--shiki-dark:#e1e4e8;--shiki-light-bg:#fff;--shiki-dark-bg:#24292e"><code><span class="line"><span style="--shiki-light:#D73A49;--shiki-dark:#F97583">const</span> <span style="--shiki-light:#D73A49;--shiki-dark:#F97583">x</span></span></code></pre>',
    );
    expect(html).not.toContain('style="');
    expect(html).toContain('class="shiki shiki-themes rshiki-');
    const classes = [...styles.keys()];
    expect(classes).toHaveLength(2);
    const tokenClass = classes.find((c) =>
      styles.get(c)?.some((d) => d.value === "#D73A49"),
    )!;
    expect(html.split(tokenClass)).toHaveLength(3);
    expect(styles.get(tokenClass)).toEqual([
      { name: "--shiki-light", value: "#D73A49" },
      { name: "--shiki-dark", value: "#F97583" },
    ]);
  });

  it("keeps font-style/weight declarations and drops anything else", () => {
    const { html, styles } = rewriteShikiHtml(
      '<span style="--shiki-light:#000;font-style:italic;position:fixed;--evil:red">x</span>',
    );
    expect(html).not.toContain("position");
    expect([...styles.values()][0]).toEqual([
      { name: "--shiki-light", value: "#000" },
      { name: "font-style", value: "italic" },
    ]);
  });

  it("drops a style attribute whose values cannot be proven safe", () => {
    const { html, styles } = rewriteShikiHtml(
      '<span style="--shiki-light:red}</style><script>alert(1)</script>">x</span>',
    );
    expect(html).not.toContain('style="');
    expect(styles.size).toBe(0);
  });
});
