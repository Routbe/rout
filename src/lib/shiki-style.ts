import { sanitizeCssValue, type CssDeclaration } from "./dynamic-style";

/**
 * Shiki emits a style attribute per token span
 * (`style="--shiki-light:#d73a49;--shiki-dark:#f97583"`). Under CSP
 * `style-src-attr 'none'` those attributes are blocked when the HTML is
 * inserted, which would strip all syntax colours on the docs pages and
 * log a violation per span.
 *
 * This rewrites Shiki's HTML before it reaches the DOM: every style
 * attribute becomes a generated class, and the declarations for each
 * class are returned alongside so the caller can apply them through
 * CSSOM (not blocked by style-src-attr) in a layout effect. Only
 * declarations Shiki actually emits survive — `--shiki-*` custom
 * properties and plain text styling — and every value still passes the
 * same sanitizer as dynamic styles, so a theme value can never break
 * out of its declaration.
 */

const ALLOWED_PROPERTIES = new Set([
  "color",
  "background-color",
  "font-style",
  "font-weight",
  "text-decoration",
  "text-decoration-line",
  "text-decoration-style",
  "text-decoration-color",
]);

function parseDeclarations(styleAttribute: string): CssDeclaration[] {
  const declarations: CssDeclaration[] = [];
  for (const part of styleAttribute.split(";")) {
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    const name = part.slice(0, colon).trim();
    if (!name.startsWith("--shiki-") && !ALLOWED_PROPERTIES.has(name)) continue;
    const value = sanitizeCssValue(part.slice(colon + 1));
    if (value) declarations.push({ name, value });
  }
  return declarations;
}

/** Stable class name for a declaration block (same block, same class). */
function classFor(declarations: CssDeclaration[]): string {
  const text = declarations.map((d) => `${d.name}:${d.value}`).join(";");
  let hash = 5381;
  for (let i = 0; i < text.length; i++) {
    hash = ((hash << 5) + hash + text.charCodeAt(i)) >>> 0;
  }
  return `rshiki-${hash.toString(36)}`;
}

export interface ShikiRewrite {
  html: string;
  /** Generated class -> declarations to apply through CSSOM. */
  styles: Map<string, CssDeclaration[]>;
}

export function rewriteShikiHtml(html: string): ShikiRewrite {
  const styles = new Map<string, CssDeclaration[]>();
  const rewritten = html.replace(
    /<([a-zA-Z][a-zA-Z0-9]*)([^>]*?)\sstyle="([^"]*)"([^>]*?)>/g,
    (_match, tag: string, before: string, styleAttribute: string, after: string) => {
      const declarations = parseDeclarations(styleAttribute);
      if (!declarations.length) return `<${tag}${before}${after}>`;
      const className = classFor(declarations);
      styles.set(className, declarations);
      const attrs = `${before}${after}`;
      if (/\sclass="[^"]*"/.test(attrs)) {
        return `<${tag}${attrs.replace(/\sclass="([^"]*)"/, ` class="$1 ${className}"`)}>`;
      }
      return `<${tag}${attrs} class="${className}">`;
    },
  );
  return { html: rewritten, styles };
}
