import { sanitizeCssValue, type CssDeclaration } from "@/shared/lib/dynamic-style";

/**
 * Shiki tokens as data, never as HTML.
 *
 * CodeBlock used to call `codeToHtml` and inject the result through an
 * identity Trusted Types policy (`rout-code`). The highlighted markup
 * is now built from `codeToTokens` instead: token text renders as React
 * text (escaped by construction, no innerHTML sink), and each token's
 * style declarations become a generated class whose declarations the
 * caller applies through CSSOM — the same delivery as before, because
 * CSP `style-src-attr 'none'` refuses Shiki's per-token style
 * attributes. Only declarations Shiki actually emits survive
 * (`--shiki-*` custom properties and plain text styling) and every
 * value still passes the dynamic-style sanitizer, so a theme value can
 * never break out of its declaration.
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

function declarationsFrom(style: Record<string, string> | undefined): CssDeclaration[] {
  const declarations: CssDeclaration[] = [];
  for (const [name, raw] of Object.entries(style ?? {})) {
    if (!name.startsWith("--shiki-") && !ALLOWED_PROPERTIES.has(name)) continue;
    const value = sanitizeCssValue(raw);
    if (value) declarations.push({ name, value });
  }
  return declarations;
}

/** Parse a `name:value;…` declaration block (Shiki's rootStyle). */
function parseDeclarationBlock(block: string | false | undefined): CssDeclaration[] {
  const style: Record<string, string> = {};
  for (const part of (block || "").split(";")) {
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    style[part.slice(0, colon).trim()] = part.slice(colon + 1).trim();
  }
  return declarationsFrom(style);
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

export interface ShikiToken {
  content: string;
  /** Generated class carrying this token's declarations, if any. */
  className?: string;
}

export interface ShikiTokenModel {
  /** Class for the <pre> root declarations (theme fg/bg variables). */
  rootClassName?: string;
  lines: ShikiToken[][];
  /** Generated class -> declarations to apply through CSSOM. */
  styles: Map<string, CssDeclaration[]>;
}

/** The slice of Shiki's TokensResult this module consumes. */
export interface ShikiTokensInput {
  tokens: { content: string; htmlStyle?: Record<string, string> }[][];
  rootStyle?: string | false;
}

export function shikiTokenModel(input: ShikiTokensInput): ShikiTokenModel {
  const styles = new Map<string, CssDeclaration[]>();
  const register = (declarations: CssDeclaration[]): string | undefined => {
    if (!declarations.length) return undefined;
    const className = classFor(declarations);
    styles.set(className, declarations);
    return className;
  };

  const rootClassName = register(parseDeclarationBlock(input.rootStyle));
  const lines = input.tokens.map((line) => {
    const tokens: ShikiToken[] = [];
    for (const token of line) {
      const className = register(declarationsFrom(token.htmlStyle));
      const previous = tokens[tokens.length - 1];
      // Merge neighbours sharing a class, like codeToHtml did, so the
      // DOM stays one span per colour run.
      if (previous && previous.className === className) {
        previous.content += token.content;
      } else {
        tokens.push({ content: token.content, className });
      }
    }
    return tokens;
  });
  return { rootClassName, lines, styles };
}
