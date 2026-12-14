import type { CSSProperties } from "react";

/**
 * Turning a React style object into CSS declarations without a style
 * attribute (CSP `style-src-attr 'none'`, docs/security/BROWSER-HARDENING.md).
 *
 * The same sanitized declarations feed both delivery paths in
 * src/components/DynStyle.tsx: a nonce'd scoped <style> element for
 * SSR/no-JS first paint, and CSSOM `setProperty` after hydration and on
 * client-side mounts (CSSOM is not a style attribute and is not blocked
 * by style-src-attr; a client-rendered <style> element without a nonce
 * would be blocked by style-src-elem).
 *
 * Values come from user data (profile colours, gradients, image URLs), so
 * a value must never be able to break out of its declaration inside the
 * SSR <style> element: anything that could terminate the declaration,
 * close the element, or smuggle a second rule is dropped, exactly like a
 * browser drops an invalid declaration assigned through CSSOM. Legitimate
 * values keep working: gradients, `url("https://…")`,
 * `url("data:image/svg+xml,…;…")` (semicolons inside a quoted url are
 * data, not declaration terminators), font stacks with quotes, `var(--x)`,
 * `env(safe-area-inset-*)`, `calc()`/`max()`.
 */

export interface CssDeclaration {
  /** Kebab-case property name, or a `--custom-property`. */
  name: string;
  value: string;
}

/** React's unitless-number properties: a bare number stays bare. */
const UNITLESS = new Set([
  "animationIterationCount",
  "aspectRatio",
  "columnCount",
  "columns",
  "flex",
  "flexGrow",
  "flexShrink",
  "fontWeight",
  "gridColumn",
  "gridColumnEnd",
  "gridColumnStart",
  "gridRow",
  "gridRowEnd",
  "gridRowStart",
  "lineHeight",
  "opacity",
  "order",
  "orphans",
  "scale",
  "tabSize",
  "widows",
  "zIndex",
  "zoom",
  "fillOpacity",
  "floodOpacity",
  "stopOpacity",
  "strokeDasharray",
  "strokeDashoffset",
  "strokeMiterlimit",
  "strokeOpacity",
  "strokeWidth",
]);

const CUSTOM_PROPERTY = /^--[a-zA-Z0-9_-]+$/;
const CAMEL_PROPERTY = /^[a-z][a-zA-Z0-9]*$/;
const VENDOR_PROPERTY = /^(Webkit|Moz|O)([A-Z][a-zA-Z0-9]*)$/;
const MS_PROPERTY = /^ms([A-Z][a-zA-Z0-9]*)$/;

function kebab(property: string): string | null {
  if (CUSTOM_PROPERTY.test(property)) return property;
  const vendor = VENDOR_PROPERTY.exec(property);
  if (vendor) {
    return `-${vendor[1]!.toLowerCase()}${vendor[2]!.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
  }
  const ms = MS_PROPERTY.exec(property);
  if (ms) return `-ms${ms[1]!.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
  if (!CAMEL_PROPERTY.test(property)) return null;
  return property.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
}

/**
 * One declaration value, or null when it cannot be proven to stay inside
 * its declaration. `!important` is rejected: React style objects cannot
 * express it (a CSSOM assignment with it is dropped), so honouring it in
 * the stylesheet path would change cascade behaviour instead of
 * preserving it.
 */
export function sanitizeCssValue(raw: string): string | null {
  const value = raw.trim();
  if (!value || value.length > 1_000_000) return null;
  if (/[<>{}\\]/.test(value)) return null;
  if (/[\u0000-\u001f\u007f]/.test(value)) return null;
  if (value.includes("/*") || value.includes("*/")) return null;
  if (/!\s*important\b/i.test(value)) return null;
  if (/expression\s*\(|javascript\s*:|-moz-binding/i.test(value)) return null;

  // Semicolons terminate a declaration only outside quotes and
  // parentheses; inside url("data:image/svg+xml;…") they are data.
  let quote: string | null = null;
  let depth = 0;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth < 0) return null;
    } else if (ch === ";" && depth === 0) return null;
  }
  if (quote || depth !== 0) return null;

  // url(...) targets: https, root-relative, fragment, blob and data:image
  // only — never data:text/html, file:, or a scheme-relative surprise.
  for (const match of value.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\)/gi)) {
    const target = (match[1] ?? match[2] ?? match[3] ?? "").trim();
    if (
      !(
        target.startsWith("https://") ||
        (target.startsWith("/") && !target.startsWith("//")) ||
        target.startsWith("#") ||
        target.startsWith("blob:") ||
        /^data:image\/(png|jpeg|webp|gif|svg\+xml)[;,]/i.test(target)
      )
    ) {
      return null;
    }
  }
  return value;
}

/** Sanitized declarations for a style object (empty when nothing applies). */
export function styleDeclarations(
  style: CSSProperties | null | undefined | false,
): CssDeclaration[] {
  if (!style) return [];
  const declarations: CssDeclaration[] = [];
  for (const [property, raw] of Object.entries(style)) {
    if (raw === null || raw === undefined || raw === "" || typeof raw === "boolean") continue;
    const name = kebab(property);
    if (!name) continue;
    const text =
      typeof raw === "number"
        ? property.startsWith("--") || UNITLESS.has(property)
          ? String(raw)
          : `${raw}px`
        : String(raw);
    const value = sanitizeCssValue(text);
    if (value) declarations.push({ name, value });
  }
  return declarations;
}

/** Declaration block text (`color:red;background:#fff`), "" when empty. */
export function declarationsToCss(declarations: CssDeclaration[]): string {
  return declarations.map((d) => `${d.name}:${d.value}`).join(";");
}
