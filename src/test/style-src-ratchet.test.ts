// @vitest-environment node
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

/**
 * Zero-residue guard for CSP `style-src-attr 'none'` (app-wide: public,
 * studio, auth/secure and the admin build; src/lib/security-headers.ts).
 *
 * No JSX element that renders a DOM node may carry a style prop: that
 * becomes a style attribute in SSR HTML, which the policy refuses.
 * Dynamic styles go through <DynStyle> (nonce'd scoped <style> element
 * for SSR/no-JS, CSSOM on the client) or plain Tailwind classes.
 *
 * The only style props left in the app are internal component APIs whose
 * leaf is a DynStyle (profile cards receiving styleFor(...) from
 * ProfileView) — those never reach the DOM as an attribute, and this
 * test pins the exact allowlist so a new one is a conscious decision.
 * E-mail templates (src/emails) render to mail HTML, not a browser
 * document, and keep their inline styles by necessity.
 */
const INTERNAL_STYLE_PROP_COMPONENTS = new Set([
  "AudioBlockCard",
  "BookingBlock",
  "BookingCard",
  "ContactFormCard",
  "CountdownCard",
  "EventListCard",
  "FaqCard",
  "FeedbackCard",
  "GalleryCard",
  "MapCard",
  "MediaEmbedCard",
  "NewsletterBlock",
  "PollCard",
  "ProfileEventList",
  "ProfileFeedback",
  "PromoBlock",
  "ShareMenu",
  "SocialFeedCard",
  "SocialGridCard",
  "VisualWidgetCard",
]);

function tsxFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory()
      ? tsxFiles(path)
      : path.endsWith(".tsx")
        ? [path]
        : [];
  });
}

function scan(): { styleProps: string[]; styleElements: string[] } {
  const styleProps: string[] = [];
  const styleElements: string[] = [];
  for (const file of tsxFiles("src")) {
    if (file.endsWith(".test.tsx")) continue;
    const inEmails = file.startsWith(join("src", "emails"));
    const source = readFileSync(file, "utf8");
    const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const visit = (node: ts.Node): void => {
      if (!inEmails && ts.isJsxAttribute(node) && node.name.getText(sf) === "style") {
        const tag = node.parent.parent.tagName.getText(sf);
        if (tag !== "DynStyle" && !INTERNAL_STYLE_PROP_COMPONENTS.has(tag)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;
          styleProps.push(`${file}:${line} <${tag} style=…>`);
        }
      }
      if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node)) {
        const opening = ts.isJsxElement(node) ? node.openingElement : node;
        if (opening.tagName.getText(sf) === "style") {
          const hasNonce = opening.attributes.properties.some(
            (a) => ts.isJsxAttribute(a) && a.name.getText(sf) === "nonce",
          );
          if (!hasNonce) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;
            styleElements.push(`${file}:${line} <style> without nonce`);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return { styleProps, styleElements };
}

const scanned = scan();

it("no style prop reaches a DOM element anywhere in the app", () => {
  expect(scanned.styleProps).toEqual([]);
});

it("no inline <style> elements without a CSP nonce", () => {
  expect(scanned.styleElements).toEqual([]);
});
