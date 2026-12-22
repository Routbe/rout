import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { shikiTokenModel, type ShikiTokenModel } from "@/lib/shiki-style";

/**
 * Shiki with the JavaScript regex engine: no WebAssembly on the main
 * thread, so no 'wasm-unsafe-eval' in the CSP anywhere. The default
 * Oniguruma engine silently never highlighted on documentation routes
 * outside the old wasm allowlist (/dev/*, /about/*, …) — the catch
 * below kept the plain <pre>, so nobody saw the failure. A grammar
 * the JS engine cannot compile still falls back to plain text.
 */
let highlighterPromise: Promise<{
  getLoadedLanguages(): string[];
  loadLanguage(lang: never): Promise<void>;
  codeToTokens(code: string, options: never): import("@/lib/shiki-style").ShikiTokensInput;
}> | null = null;

async function highlightTokens(code: string, language: string) {
  if (!highlighterPromise) {
    highlighterPromise = (async () => {
      const [{ createHighlighter }, { createJavaScriptRegexEngine }] = await Promise.all([
        import("shiki/bundle/web"),
        import("shiki/engine/javascript"),
      ]);
      return createHighlighter({
        langs: [],
        themes: ["github-light", "github-dark"],
        engine: createJavaScriptRegexEngine(),
      }) as never;
    })();
  }
  const highlighter = await highlighterPromise;
  if (!highlighter.getLoadedLanguages().includes(language)) {
    await highlighter.loadLanguage(language as never);
  }
  return highlighter.codeToTokens(code, {
    lang: language,
    themes: { light: "github-light", dark: "github-dark" },
    defaultColor: false,
  } as never);
}

export function CodeBlock({ code, language = "text", title }: { code: string; language?: string; title?: string }) {
  const [highlighted, setHighlighted] = useState<ShikiTokenModel | null>(null);
  const codeRef = useRef<HTMLDivElement>(null);
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let alive = true;
    setHighlighted(null);
    void highlightTokens(code, language).then(value => { if (alive) setHighlighted(shikiTokenModel(value)); }).catch(() => { if (alive) setHighlighted(null); });
    return () => { alive = false; };
  }, [code, language]);
  // Tokens render as React text (no HTML sink, no Trusted Types
  // policy); per-token declarations become classes (CSP
  // style-src-attr 'none') applied through CSSOM here, before paint,
  // so colours never flash.
  useLayoutEffect(() => {
    const root = codeRef.current;
    if (!root || !highlighted) return;
    for (const [className, declarations] of highlighted.styles) {
      root.querySelectorAll<HTMLElement>(`.${className}`).forEach((el) => {
        for (const declaration of declarations) el.style.setProperty(declaration.name, declaration.value);
      });
    }
  }, [highlighted]);
  async function copy() { try { await navigator.clipboard.writeText(code); setCopied(true); setFailed(false); setTimeout(() => setCopied(false), 1800); } catch { setFailed(true); } }
  return <figure className="docs-code not-prose my-7 overflow-hidden rounded-lg border border-border"><figcaption className="flex min-h-12 items-center justify-between gap-3 border-b border-border px-4 text-xs text-muted-foreground"><span className="flex min-w-0 items-center gap-3"><span className="docs-window-dots flex gap-1.5" aria-hidden><i /><i /><i /></span><span className="truncate font-mono">{title ?? language}</span></span><Button variant="ghost" size="icon" onClick={copy} aria-label={copied ? "Code gekopieerd" : "Kopieer code"} title="Kopieer code">{copied ? <Check /> : <Copy />}</Button></figcaption>{highlighted ? <div ref={codeRef} className="overflow-x-auto p-5 text-xs leading-6"><pre className={`shiki shiki-themes github-light github-dark${highlighted.rootClassName ? ` ${highlighted.rootClassName}` : ""}`} tabIndex={0}><code>{highlighted.lines.map((line, lineIndex) => <span key={lineIndex} className="line">{line.map((token, tokenIndex) => <span key={tokenIndex} className={token.className}>{token.content}</span>)}{lineIndex < highlighted.lines.length - 1 ? "\n" : null}</span>)}</code></pre></div> : <pre className="overflow-x-auto p-5 text-xs leading-6"><code>{code}</code></pre>}<span className="sr-only" role="status">{copied ? "Code gekopieerd" : failed ? "Kopiëren niet beschikbaar" : ""}</span></figure>;
}