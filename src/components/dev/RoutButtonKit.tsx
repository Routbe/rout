import { useLayoutEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { CodeBlock } from "@/components/CodeBlock";
import { ROUT_BUTTON_LABELS, routButtonSnippet, type RoutButtonMode, type RoutButtonTheme } from "@/lib/oauth/button-kit";
import { LOGO_INNER, LOGO_VIEWBOX } from "@/lib/brand/logo";
import { SvgMarkup } from "@/components/SvgMarkup";

/**
 * Renders the snippet's button as React elements — no raw HTML, so no
 * Trusted Types policy. The markup mirrors routButtonSnippet exactly
 * (same classes, logo, label; a test pins the two together) but is
 * built from the same constants instead of parsing the snippet string
 * back into the DOM. The snippet's <style> element cannot carry our
 * CSP nonce, so its rules are lifted out and applied as a
 * constructable stylesheet; the code the integrator copies is
 * unchanged. The preview button never submits: type="button",
 * tabIndex -1, inside an aria-hidden wrapper.
 */
function snippetCss(mode: RoutButtonMode, theme: RoutButtonTheme) {
  const cssParts: string[] = [];
  let snippet = routButtonSnippet(mode, theme);
  for (;;) {
    const next = snippet.replace(/<style>([\s\S]*?)<\/style>/g, (_match, css: string) => {
      cssParts.push(css);
      return "";
    });
    if (next === snippet) break;
    snippet = next;
  }
  return cssParts.join("\n");
}

function ButtonPreview({ mode, theme }: { mode: RoutButtonMode; theme: RoutButtonTheme }) {
  const css = snippetCss(mode, theme);
  useLayoutEffect(() => {
    if (!css || !("adoptedStyleSheets" in document) || typeof CSSStyleSheet === "undefined") return;
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(css);
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
    return () => {
      document.adoptedStyleSheets = document.adoptedStyleSheets.filter((s) => s !== sheet);
    };
  }, [css]);
  return (
    <div aria-hidden>
      <button className={`rout-button rout-button--${theme}`} type="button" tabIndex={-1}>
        <svg
          viewBox={`0 0 ${LOGO_VIEWBOX.width} ${LOGO_VIEWBOX.height}`}
          width={22}
          height={22}
          fill="currentColor"
          aria-hidden
        >
          <g>
            <SvgMarkup markup={LOGO_INNER} />
          </g>
        </svg>
        <span>{ROUT_BUTTON_LABELS[mode]}</span>
      </button>
    </div>
  );
}

export function RoutButtonKit() {
  const [mode, setMode] = useState<RoutButtonMode>("login");
  const [theme, setTheme] = useState<RoutButtonTheme>("dark");
  return <section className="space-y-4" aria-labelledby="rout-button-kit">
    <h2 id="rout-button-kit" className="font-display text-2xl">Officiële ROUT-knoppen</h2>
    <div className="flex flex-wrap gap-2" role="group" aria-label="Knopvariant">
      {(["login", "connect", "verify"] as const).map((m) => (
        <Button key={m} variant={mode === m ? "secondary" : "ghost"} aria-pressed={mode === m} onClick={() => setMode(m)}>{ROUT_BUTTON_LABELS[m]}</Button>
      ))}
    </div>
    <div className="flex flex-wrap gap-2" role="group" aria-label="Knopkleur">
      <Button variant={theme === "dark" ? "secondary" : "ghost"} aria-pressed={theme === "dark"} onClick={() => setTheme("dark")}>Zwart</Button>
      <Button variant={theme === "light" ? "secondary" : "ghost"} aria-pressed={theme === "light"} onClick={() => setTheme("light")}>Wit</Button>
    </div>
    <div className="grid gap-3 sm:grid-cols-2" aria-label="Voorbeeld van de officiële ROUT-knoppen">
      {(["dark", "light"] as const).map((t) => (
        <div key={t} className={`flex min-h-28 flex-col items-center justify-center gap-2 rounded-2xl border border-border p-6 ${t === "dark" ? "bg-card" : "bg-muted"}`}>
          <ButtonPreview mode={mode} theme={t} />
          <span className="text-xs text-muted-foreground">{t === "dark" ? "Zwart — voor lichte achtergronden" : "Wit — voor donkere of gekleurde achtergronden"}</span>
        </div>
      ))}
    </div>
    <p className="text-sm text-muted-foreground">{mode === "login" ? "Doorgaan maakt een sessie in jouw app na de bevestigde ROUT-terugkeer." : mode === "connect" ? "Verbinden koppelt ROUT aan een al ingelogd account in jouw app; het vervangt geen account of sessie." : "Verifiëren vraagt later extra gegevens (echt mens, volledige naam) voor een al ingelogd account. ROUT toont het lid alleen wat nieuw is; eerdere toestemming blijft."}</p>
    <p className="text-sm text-muted-foreground">De code is de knop, niet de volledige login. Maak eerst de aangegeven handler en een exact geregistreerd terugkeeradres. Start nooit automatisch bij het openen van een pagina. Google en andere aanmeldmethodes hebben hun eigen implementatie nodig.</p>
    <CodeBlock
      code={routButtonSnippet(mode, theme)}
      language="html"
      collapsible
      title={`Toon code — ${theme === "dark" ? "zwarte" : "witte"} knop (HTML)`}
      copyLabel="Kopieer code"
      copiedLabel="Gekopieerd!"
    />
  </section>;
}