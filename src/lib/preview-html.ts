import { sanitizeCssValue, type CssDeclaration } from "@/shared/lib/dynamic-style";

/**
 * E-mail/signature previews render generated HTML (full of style
 * attributes, by mail necessity) in a srcDoc iframe. A srcDoc document
 * inherits the embedder's CSP, so under `style-src-attr 'none'` every
 * one of those attributes — and any <style> element without a nonce —
 * is refused inside the preview too (measured in Chromium).
 *
 * The preview therefore rewrites the HTML before it reaches the iframe:
 * style attributes become `data-rstyle` indexes into a declaration
 * table, <style> elements are lifted out as CSS text, and
 * HtmlPreviewFrame applies both through CSSOM / a constructable
 * stylesheet in the iframe document on load. The HTML users copy or
 * send is untouched; only the preview copy is rewritten.
 */

const PROPERTY = /^(--[a-zA-Z0-9_-]+|-?[a-z][a-z0-9-]*)$/;

function parseDeclarations(styleAttribute: string): CssDeclaration[] {
  const declarations: CssDeclaration[] = [];
  // Split on semicolons outside quotes/parentheses (data: urls, fonts).
  let quote: string | null = null;
  let depth = 0;
  let start = 0;
  const parts: string[] = [];
  for (let i = 0; i < styleAttribute.length; i++) {
    const ch = styleAttribute[i]!;
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "(") depth++;
    else if (ch === ")") depth--;
    else if (ch === ";" && depth === 0) {
      parts.push(styleAttribute.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(styleAttribute.slice(start));
  for (const part of parts) {
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    const name = part.slice(0, colon).trim().toLowerCase();
    if (!PROPERTY.test(name)) continue;
    const value = sanitizeCssValue(part.slice(colon + 1));
    if (value) declarations.push({ name, value });
  }
  return declarations;
}

export interface PreviewRewrite {
  html: string;
  /** data-rstyle index -> declarations to apply through CSSOM. */
  styles: CssDeclaration[][];
  /** CSS text lifted out of <style> elements. */
  css: string;
}

export function rewritePreviewHtml(html: string): PreviewRewrite {
  const styles: CssDeclaration[][] = [];
  const cssParts: string[] = [];
  // Repeat until stable: removing one nested <style> element can splice
  // the surrounding text into a new one ("<sty<style>…</style>le>"), so a
  // single global pass is not a complete sanitization.
  let withoutStyleElements = html;
  for (;;) {
    const next = withoutStyleElements.replace(
      /<style\b[^>]*>([\s\S]*?)<\/style>/gi,
      (_match, css: string) => {
        cssParts.push(css);
        return "";
      },
    );
    if (next === withoutStyleElements) break;
    withoutStyleElements = next;
  }
  const rewritten = withoutStyleElements.replace(
    /\sstyle=(?:"([^"]*)"|'([^']*)')/gi,
    (_match, doubleQuoted: string | undefined, singleQuoted: string | undefined) => {
      const declarations = parseDeclarations(doubleQuoted ?? singleQuoted ?? "");
      if (!declarations.length) return "";
      styles.push(declarations);
      return ` data-rstyle="${styles.length - 1}"`;
    },
  );
  return { html: rewritten, styles, css: cssParts.join("\n") };
}
