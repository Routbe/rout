import * as React from "react";

/**
 * Code-generated SVG markup (QR frames, artistic QR, brand logo) rendered
 * as React elements — never through an HTML sink.
 *
 * The generators (src/components/QRFrames.tsx, src/lib/artistic-patterns.ts)
 * produce SVG *strings* because the same string is the exported artefact.
 * The preview used to inject that string with dangerouslySetInnerHTML
 * behind an identity Trusted Types policy (`rout-svg`): any string the
 * generator interpolated (frame label, colours, font stack) reached an
 * innerHTML sink unexamined, and the policy existed only to bless it.
 *
 * This module is the boundary instead: a small XML parser turns the
 * string into a React tree through an explicit allowlist. Only
 * presentation/geometry elements and attributes survive; script,
 * foreignObject, animation elements, event handlers, style attributes
 * and non-fragment references are dropped, text is entity-decoded and
 * re-escaped by React, and malformed markup fails closed (renders
 * nothing) rather than being handed to a browser HTML parser. There is
 * no innerHTML, DOMParser or TrustedHTML anywhere on this path, so
 * `require-trusted-types-for 'script'` needs no policy for it.
 */

const ALLOWED_TAGS = new Set([
  "svg",
  "g",
  "defs",
  "path",
  "rect",
  "circle",
  "ellipse",
  "line",
  "polyline",
  "polygon",
  "text",
  "tspan",
  "linearGradient",
  "radialGradient",
  "stop",
  "clipPath",
  "mask",
  "pattern",
  "use",
  "image",
  "title",
  "desc",
  "symbol",
  "marker",
  "filter",
  "feGaussianBlur",
  "feTurbulence",
  "feDisplacementMap",
  "feOffset",
  "feFlood",
  "feComposite",
  "feMerge",
  "feMergeNode",
  "feColorMatrix",
  "feDropShadow",
]);

/** Attribute name in markup -> React prop name. Anything absent is dropped. */
const ALLOWED_ATTRS: Record<string, string> = {
  id: "id",
  class: "className",
  viewBox: "viewBox",
  preserveAspectRatio: "preserveAspectRatio",
  x: "x",
  y: "y",
  x1: "x1",
  y1: "y1",
  x2: "x2",
  y2: "y2",
  cx: "cx",
  cy: "cy",
  r: "r",
  rx: "rx",
  ry: "ry",
  width: "width",
  height: "height",
  d: "d",
  points: "points",
  transform: "transform",
  fill: "fill",
  "fill-opacity": "fillOpacity",
  "fill-rule": "fillRule",
  stroke: "stroke",
  "stroke-width": "strokeWidth",
  "stroke-linecap": "strokeLinecap",
  "stroke-linejoin": "strokeLinejoin",
  "stroke-dasharray": "strokeDasharray",
  "stroke-dashoffset": "strokeDashoffset",
  "stroke-opacity": "strokeOpacity",
  "stroke-miterlimit": "strokeMiterlimit",
  opacity: "opacity",
  "clip-path": "clipPath",
  "clip-rule": "clipRule",
  mask: "mask",
  filter: "filter",
  "font-family": "fontFamily",
  "font-size": "fontSize",
  "font-weight": "fontWeight",
  "font-style": "fontStyle",
  "letter-spacing": "letterSpacing",
  "text-anchor": "textAnchor",
  "dominant-baseline": "dominantBaseline",
  "shape-rendering": "shapeRendering",
  gradientUnits: "gradientUnits",
  gradientTransform: "gradientTransform",
  spreadMethod: "spreadMethod",
  offset: "offset",
  "stop-color": "stopColor",
  "stop-opacity": "stopOpacity",
  patternUnits: "patternUnits",
  patternTransform: "patternTransform",
  maskUnits: "maskUnits",
  maskContentUnits: "maskContentUnits",
  clipPathUnits: "clipPathUnits",
  href: "href",
  "xlink:href": "href",
  role: "role",
  "aria-hidden": "aria-hidden",
  "aria-label": "aria-label",
  focusable: "focusable",
  // Filter primitives (artistic QR textures).
  result: "result",
  in: "in",
  in2: "in2",
  scale: "scale",
  seed: "seed",
  numOctaves: "numOctaves",
  baseFrequency: "baseFrequency",
  type: "type",
  stdDeviation: "stdDeviation",
  xChannelSelector: "xChannelSelector",
  yChannelSelector: "yChannelSelector",
  edgeMode: "edgeMode",
  stitchTiles: "stitchTiles",
  values: "values",
  mode: "mode",
  operator: "operator",
  k1: "k1",
  k2: "k2",
  k3: "k3",
  k4: "k4",
  dx: "dx",
  dy: "dy",
  "flood-color": "floodColor",
  "flood-opacity": "floodOpacity",
  markerWidth: "markerWidth",
  markerHeight: "markerHeight",
  refX: "refX",
  refY: "refY",
  orient: "orient",
};

const FRAGMENT_REF = /^url\(#[A-Za-z0-9_-]+\)$/;
const SAFE_ID = /^[A-Za-z0-9_-]+$/;

/**
 * An href may only reference a fragment in the same document (use/mask)
 * or an inert raster/base64 image the generators embed. Never a scheme
 * that can navigate or execute, never a cross-origin fetch from a
 * preview.
 */
function isSafeHref(value: string): boolean {
  return (
    /^#[A-Za-z0-9_-]+$/.test(value) ||
    /^data:image\/(?:png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(value) ||
    /^data:image\/svg\+xml;base64,[A-Za-z0-9+/=]+$/.test(value) ||
    /^blob:/.test(value) ||
    (value.startsWith("/") && !value.startsWith("//"))
  );
}

function sanitizeAttrs(raw: Record<string, string>): Record<string, string> {
  const props: Record<string, string> = {};
  for (const [name, value] of Object.entries(raw)) {
    const prop = ALLOWED_ATTRS[name];
    if (!prop) continue;
    if (/[<>\u0000-\u001f\u007f]/.test(value)) continue;
    if (/javascript\s*:|expression\s*\(/i.test(value)) continue;
    if (prop === "href" && !isSafeHref(value)) continue;
    if (prop === "id" && !SAFE_ID.test(value)) continue;
    // Paint/clip/mask/filter references must stay inside this document.
    if (/url\(/i.test(value) && !FRAGMENT_REF.test(value.trim())) continue;
    props[prop] = value;
  }
  return props;
}

function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (_match, entity: string) => {
    switch (entity) {
      case "amp":
        return "&";
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "quot":
        return '"';
      case "apos":
        return "'";
      default: {
        const code = entity.startsWith("#x")
          ? parseInt(entity.slice(2), 16)
          : parseInt(entity.slice(1), 10);
        return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
          ? String.fromCodePoint(code)
          : "";
      }
    }
  });
}

interface ParsedNode {
  tag: string;
  attrs: Record<string, string>;
  children: (ParsedNode | string)[];
}

class ParseError extends Error {}

/**
 * Strict-enough XML parser for generator output: elements, quoted
 * attributes, text, comments, processing instructions, CDATA. Anything
 * it cannot prove well-formed throws and the caller renders nothing —
 * a broken preview, never a browser-parsed string.
 */
function parseMarkup(markup: string): (ParsedNode | string)[] {
  let pos = 0;
  const len = markup.length;

  function parseNodes(closingTag: string | null): (ParsedNode | string)[] {
    const nodes: (ParsedNode | string)[] = [];
    while (pos < len) {
      if (markup.startsWith("<!--", pos)) {
        const end = markup.indexOf("-->", pos + 4);
        if (end === -1) throw new ParseError("unterminated comment");
        pos = end + 3;
        continue;
      }
      if (markup.startsWith("<![CDATA[", pos)) {
        const end = markup.indexOf("]]>", pos + 9);
        if (end === -1) throw new ParseError("unterminated CDATA");
        nodes.push(markup.slice(pos + 9, end));
        pos = end + 3;
        continue;
      }
      if (markup.startsWith("<?", pos)) {
        const end = markup.indexOf("?>", pos + 2);
        if (end === -1) throw new ParseError("unterminated processing instruction");
        pos = end + 2;
        continue;
      }
      if (markup.startsWith("<!", pos)) {
        // DOCTYPE and friends: generator output never needs one; skip a
        // simple declaration, refuse anything with an internal subset
        // (entity definitions are exactly what must not be honoured).
        const end = markup.indexOf(">", pos + 2);
        if (end === -1 || markup.slice(pos, end).includes("[")) {
          throw new ParseError("unsupported declaration");
        }
        pos = end + 1;
        continue;
      }
      if (markup.startsWith("</", pos)) {
        const end = markup.indexOf(">", pos + 2);
        if (end === -1) throw new ParseError("unterminated closing tag");
        const name = markup.slice(pos + 2, end).trim();
        if (closingTag === null || name !== closingTag) {
          throw new ParseError(`unexpected closing tag ${name}`);
        }
        pos = end + 1;
        return nodes;
      }
      if (markup[pos] === "<") {
        nodes.push(parseElement());
        continue;
      }
      const next = markup.indexOf("<", pos);
      const text = markup.slice(pos, next === -1 ? len : next);
      pos = next === -1 ? len : next;
      if (text) nodes.push(decodeEntities(text));
    }
    if (closingTag !== null) throw new ParseError(`unclosed ${closingTag}`);
    return nodes;
  }

  function parseElement(): ParsedNode {
    // pos is at '<' and the next char starts a name.
    let i = pos + 1;
    const nameMatch = /^[A-Za-z][A-Za-z0-9_-]*/.exec(markup.slice(i));
    if (!nameMatch) throw new ParseError("invalid element name");
    const tag = nameMatch[0];
    i += tag.length;
    const attrs: Record<string, string> = {};
    for (;;) {
      while (i < len && /\s/.test(markup[i]!)) i++;
      if (markup.startsWith("/>", i)) {
        pos = i + 2;
        return { tag, attrs, children: [] };
      }
      if (markup[i] === ">") {
        pos = i + 1;
        const children = parseNodes(tag);
        return { tag, attrs, children };
      }
      const attrMatch = /^[A-Za-z_:][A-Za-z0-9_.:-]*/.exec(markup.slice(i));
      if (!attrMatch) throw new ParseError(`invalid attribute in ${tag}`);
      const attrName = attrMatch[0];
      i += attrName.length;
      while (i < len && /\s/.test(markup[i]!)) i++;
      if (markup[i] !== "=") throw new ParseError(`attribute ${attrName} without value`);
      i++;
      while (i < len && /\s/.test(markup[i]!)) i++;
      const quote = markup[i];
      if (quote !== '"' && quote !== "'") {
        throw new ParseError(`unquoted attribute ${attrName}`);
      }
      const valueEnd = markup.indexOf(quote, i + 1);
      if (valueEnd === -1) throw new ParseError(`unterminated attribute ${attrName}`);
      attrs[attrName] = decodeEntities(markup.slice(i + 1, valueEnd));
      i = valueEnd + 1;
    }
  }

  return parseNodes(null);
}

function toReact(nodes: (ParsedNode | string)[], keyPrefix: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  nodes.forEach((node, index) => {
    const key = `${keyPrefix}-${index}`;
    if (typeof node === "string") {
      // Inter-element whitespace in generator templates is layout noise;
      // text inside <text> is preserved by the parent check below.
      out.push(node);
      return;
    }
    if (!ALLOWED_TAGS.has(node.tag)) return; // dropped with its subtree
    const props = sanitizeAttrs(node.attrs);
    const children =
      node.tag === "text" || node.tag === "tspan" || node.tag === "title" || node.tag === "desc"
        ? node.children.map((child, childIndex) =>
            typeof child === "string" ? child : toReact([child], `${key}-${childIndex}`),
          )
        : toReact(
            node.children.filter((child) => typeof child !== "string" || child.trim() !== ""),
            key,
          );
    out.push(React.createElement(node.tag, { ...props, key }, ...children));
  });
  return out;
}

/**
 * Parse generator SVG into React elements, or null when the markup is
 * not provably well-formed. Exported for tests; components use
 * <SvgMarkup>.
 */
export function svgMarkupToReact(markup: string): React.ReactNode | null {
  try {
    const nodes = parseMarkup(markup);
    const elements = toReact(nodes, "svg");
    return elements.length ? elements : null;
  } catch {
    return null;
  }
}

/**
 * Render code-generated SVG markup without an HTML sink. Decorative by
 * default: callers provide the accessible name on the wrapper (button
 * label, role="img" container), exactly as with the old injected SVG.
 */
export function SvgMarkup({ markup }: { markup: string }) {
  const rendered = React.useMemo(() => svgMarkupToReact(markup), [markup]);
  return <>{rendered}</>;
}
