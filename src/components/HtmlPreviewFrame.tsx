import * as React from "react";
import { rewritePreviewHtml } from "@/lib/preview-html";

/**
 * srcDoc preview iframe that survives CSP `style-src-attr 'none'`.
 *
 * The generated HTML (e-mail, signature) keeps its style attributes in
 * the copy users send; the preview copy is rewritten by
 * rewritePreviewHtml and its declarations are applied through CSSOM —
 * plus a constructable stylesheet for lifted <style> rules — in the
 * iframe document on load. The frame stays invisible until then, so
 * the unstyled document never flashes.
 */
export function HtmlPreviewFrame({
  html,
  title,
  className,
  ref,
}: {
  html: string;
  title: string;
  className?: string;
  ref?: React.Ref<HTMLIFrameElement>;
}) {
  const frameRef = React.useRef<HTMLIFrameElement>(null);
  const [readyFor, setReadyFor] = React.useState<string | null>(null);
  const rewritten = React.useMemo(() => rewritePreviewHtml(html), [html]);
  const ready = readyFor === rewritten.html;

  const apply = React.useCallback(() => {
    const doc = frameRef.current?.contentDocument;
    if (!doc || doc.readyState === "loading") return;
    try {
      // The constructable sheet must be created in the iframe realm;
      // a sheet from the parent document is refused on adoption.
      const Sheet = doc.defaultView?.CSSStyleSheet;
      if (rewritten.css && Sheet && "adoptedStyleSheets" in doc) {
        const sheet = new Sheet();
        sheet.replaceSync(rewritten.css);
        doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet];
      }
    } catch {
      // Lifted <style> rules are progressive enhancement; the
      // per-element declarations below carry the layout.
    }
    doc.querySelectorAll<HTMLElement>("[data-rstyle]").forEach((el) => {
      const declarations = rewritten.styles[Number(el.dataset.rstyle)];
      if (!declarations) return;
      for (const declaration of declarations) {
        el.style.setProperty(declaration.name, declaration.value);
      }
    });
    setReadyFor(rewritten.html);
  }, [rewritten]);

  // srcDoc load can complete before React attaches onLoad after an
  // html change; apply directly when the document is already there.
  React.useEffect(() => {
    apply();
  }, [apply]);

  return (
    <iframe
      ref={(node) => {
        frameRef.current = node;
        if (typeof ref === "function") ref(node);
        else if (ref && typeof ref === "object") ref.current = node;
      }}
      title={title}
      srcDoc={rewritten.html}
      onLoad={apply}
      className={className}
      // Visibility through a class, not a style attribute (CSP).
      data-preview-ready={ready ? "true" : "false"}
    />
  );
}
