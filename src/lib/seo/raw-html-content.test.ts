import { describe, expect, it } from "vitest";
import { rawHtmlIssues, redirectBodyIssues, visibleText } from "./metadata-guard";
import { redirectDocument } from "./redirect-body";

const page = (body: string) =>
  `<!doctype html><html lang="nl"><head><title>Privacyverklaring van het platform | ROUT</title>` +
  `<meta name="description" content="${"Zo gaat ROUT om met je gegevens, welke leveranciers meekijken en hoe je alles laat wissen. ".repeat(1).trim()}">` +
  `<meta http-equiv="content-language" content="nl"><link rel="canonical" href="https://rout.be/privacy">` +
  `<script type="application/ld+json">{"@type":"WebPage"}</script></head><body>${body}</body></html>`;

describe("main content without JavaScript", () => {
  it("accepts a page whose text is in the server HTML", () => {
    const issues = rawHtmlIssues(page(`<main><h1>Privacy</h1><p>${"Echte inhoud. ".repeat(20)}</p></main>`));
    expect(issues.filter((i) => i.field === "content")).toEqual([]);
  });
  it("refuses an empty shell that only fills in with JavaScript", () => {
    const issues = rawHtmlIssues(page(`<div id="root"><h1>Privacy</h1></div><script>${"render();".repeat(80)}</script>`));
    expect(issues.map((i) => i.field)).toContain("content");
  });
  it("does not count script, style or noscript text as content", () => {
    expect(visibleText("<p>a</p><script>bbb</script><style>ccc</style><noscript>ddd</noscript>")).toBe("a");
  });
});

describe("redirect bodies", () => {
  it("the server's redirect document passes the redirect check", () => {
    const target = "https://rout.be/jdelplanche";
    expect(redirectBodyIssues(redirectDocument(target, "nl"), target)).toEqual([]);
  });
  it("an empty redirect body is refused", () => {
    expect(redirectBodyIssues("", "https://rout.be/x").map((i) => i.field)).toEqual(["title", "canonical"]);
  });
  it("a canonical that points elsewhere than Location is refused", () => {
    expect(redirectBodyIssues(redirectDocument("https://rout.be/a"), "https://rout.be/b")).toHaveLength(1);
  });
});
