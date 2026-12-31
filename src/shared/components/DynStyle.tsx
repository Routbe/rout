import * as React from "react";
import { declarationsToCss, styleDeclarations, type CssDeclaration } from "@/shared/lib/dynamic-style";

/**
 * Dynamic styles without a style attribute (CSP `style-src-attr 'none'`).
 *
 * Replaces `style={…}` on a DOM element (or a component that forwards
 * className/ref to one: Button, PopoverContent, lucide icons, …) with the
 * same declarations delivered two ways, so nothing flashes or shifts:
 *
 * - SSR / no-JS: a nonce'd scoped <style> element (style-src-elem allows
 *   the per-request nonce, exactly like the chart stylesheet) plus a
 *   generated class on the child. First paint is identical to the old
 *   inline style; the doubled class selector (`.rdyn-x.rdyn-x`) keeps the
 *   cascade position inline style had against utilities and hover rules,
 *   while `!important` utilities still win, as they did against inline
 *   style.
 * - After hydration and on client-side mounts: the declarations are
 *   applied through CSSOM (`el.style.setProperty`) — in the ref callback,
 *   so portal children that only mount when opened (PopoverContent,
 *   SheetContent) are styled the moment their node attaches, and in a
 *   layout effect for updates, always before paint — and the <style>
 *   element is dropped. CSSOM is not a style attribute and style-src-attr
 *   does not block it (measured in Chromium); a client-rendered <style>
 *   element could not carry the per-request nonce and would be blocked by
 *   style-src-elem, so it is never rendered on the client.
 *   `useSyncExternalStore` distinguishes the hydration render (must match
 *   the server HTML) from a fresh client mount (must not render the
 *   element at all).
 *
 * Values are sanitized in src/lib/dynamic-style.ts before either path, so
 * user data (profile colours, gradients, image URLs) cannot break out of
 * its declaration inside the SSR <style> element.
 *
 * The child must forward className and ref to the element the style
 * belongs on; wrapping a component that swallows either would lose the
 * declarations after hydration.
 */

interface DynStyleContextValue {
  nonce: string | undefined;
  /**
   * Declaration blocks already emitted as an SSR <style> element in this
   * render. Identical styles (hundreds of grid/marquee items share
   * colours and delays) emit one rule, not one element per instance.
   * The registry lives in the provider so it is per-request on the
   * server and rebuilt in the same order during hydration.
   */
  emitted: Set<string>;
}

const CspNonceContext = React.createContext<DynStyleContextValue>({
  nonce: undefined,
  emitted: new Set(),
});

/** Per-request CSP nonce for SSR <style> elements (set once in __root). */
export function CspNonceProvider({
  nonce,
  children,
}: {
  nonce: string | undefined;
  children: React.ReactNode;
}) {
  const emittedRef = React.useRef<Set<string>>(null);
  if (emittedRef.current === null) emittedRef.current = new Set();
  const value = React.useMemo(
    () => ({ nonce, emitted: emittedRef.current! }),
    [nonce],
  );
  return <CspNonceContext.Provider value={value}>{children}</CspNonceContext.Provider>;
}

/** cyrb53: deterministic class name for a declaration block. */
function classForCss(css: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < css.length; i++) {
    const ch = css.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return `rdyn-${(h2 >>> 0).toString(36)}${(h1 >>> 0).toString(36)}`;
}

export function useCspNonce(): string | undefined {
  return React.useContext(CspNonceContext).nonce;
}

const emptySubscribe = () => () => {};
/** false during SSR and the hydration render, true on client mounts. */
export function useIsClient(): boolean {
  return React.useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false,
  );
}

type RefLike<T> = React.Ref<T> | undefined;

function assignRef<T>(ref: RefLike<T>, node: T | null): void {
  if (typeof ref === "function") {
    (ref as (instance: T | null) => void)(node);
  } else if (ref && typeof ref === "object") {
    (ref as React.MutableRefObject<T | null>).current = node;
  }
}

function applyDeclarations(node: HTMLElement, declarations: CssDeclaration[]): void {
  for (const declaration of declarations) {
    node.style.setProperty(declaration.name, declaration.value);
  }
}

export function DynStyle({
  style,
  children,
}: {
  style: React.CSSProperties | null | undefined | false;
  children: React.ReactElement<{ className?: string; ref?: RefLike<HTMLElement> }>;
}) {
  const { nonce, emitted } = React.useContext(CspNonceContext);
  const isClient = useIsClient();
  const declarations = styleDeclarations(style);
  const css = declarationsToCss(declarations);
  const className = classForCss(css);
  const nodeRef = React.useRef<HTMLElement | null>(null);
  const declarationsRef = React.useRef(declarations);
  declarationsRef.current = declarations;
  const childRefRef = React.useRef(children.props.ref);
  childRefRef.current = children.props.ref;

  // Stable ref identity: an inline callback would be detached and
  // re-attached on every render, churning the child's own ref with it.
  const composedRef = React.useCallback((node: HTMLElement | null) => {
    nodeRef.current = node;
    assignRef(childRefRef.current, node);
    if (node) applyDeclarations(node, declarationsRef.current);
  }, []);

  React.useLayoutEffect(() => {
    const node = nodeRef.current;
    if (!node || !css) return;
    applyDeclarations(node, declarationsRef.current);
    const applied = declarationsRef.current;
    return () => {
      for (const declaration of applied) {
        node.style.removeProperty(declaration.name);
      }
    };
  }, [css]);

  if (!css) return children;

  const child = React.cloneElement(children, {
    className: children.props.className
      ? `${children.props.className} ${className}`
      : className,
    ref: composedRef,
  } as Partial<{ className?: string; ref?: RefLike<HTMLElement> }>);

  if (isClient) return child;
  // First instance of this declaration block in the render emits the
  // rule; later instances only carry the class.
  if (emitted.has(css)) return child;
  emitted.add(css);

  return (
    <>
      {/* CSS as a text child, not an HTML sink: React assigns style
          text through textContent, so no Trusted Types policy is
          needed. The declarations are sanitized in dynamic-style.ts
          (no `<`, so the raw-text element cannot be closed early). */}
      <style nonce={nonce}>{`.${className}.${className}{${css}}`}</style>
      {child}
    </>
  );
}
