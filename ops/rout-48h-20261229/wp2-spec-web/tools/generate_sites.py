#!/usr/bin/env python3
"""Generate static site skeletons from spec tokens + tools/content.py.
0 JavaScript, 0 cookies, 0 external requests. Inline CSS from tokens."""
import html, json, shutil, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from content import SITES, NAV, LANGS

tokens = json.loads((ROOT / "spec/tokens/design-tokens.json").read_text())
A = tokens["color"]["archive"]; O = tokens["color"]["obsidian"]; T = tokens["type"]
CSS = (
 ":root{color-scheme:light dark}"
 f"body{{margin:0;background:{A['paper']['value']};color:{A['ink']['value']};"
 f"font-family:{T['sans']['stack']};font-variant-numeric:tabular-nums slashed-zero;"
 f"font-feature-settings:\"tnum\" 1,\"zero\" 1;line-height:1.55}}"
 "header,main,footer{max-width:68ch;margin:0 auto;padding:24px}"
 "header{border-bottom:1px solid currentColor;display:flex;gap:16px;align-items:center;flex-wrap:wrap}"
 "footer{border-top:1px solid currentColor;color:inherit;font-size:13px}"
 f"h1{{font-family:{T['serif']['stack']};font-size:40px;line-height:1.08;margin:16px 0}}"
 ".lead{font-size:17px}li{margin:8px 0}nav a{margin-right:16px}"
 "a{color:var(--accent)} .brand{font-family:" + T['mono']['stack'] + ";letter-spacing:.08em}"
 ".langs a{margin-right:8px;text-transform:uppercase;font-size:13px}"
 f"@media(prefers-color-scheme:dark){{body{{background:{O['ground']['value']};color:{O['ink']['value']}}}}}"
 "@media(prefers-reduced-motion:reduce){*{transition:none!important}}"
 "*{border-radius:0}"
)

def esc(s): return html.escape(s, quote=True)

def url(domain, lang, slug):
    return f"https://{domain}/{lang}/" if slug == "index" else f"https://{domain}/{lang}/{slug}.html"

def rel(lang, slug):  # relative link from a page in same lang dir
    return "./" if slug == "index" else f"{slug}.html"

def page(site, lang, slug):
    title, lead, points = site["pages"][slug][lang]
    accent = A[site["accentKey"]]["value"] if site["accentKey"] in A else A["ink"]["value"]
    canonical = url(site["domain"], lang, slug)
    hreflang = "".join(
        f'<link rel="alternate" hreflang="{l}" href="{url(site["domain"], l, slug)}">'
        for l in LANGS)
    hreflang += f'<link rel="alternate" hreflang="x-default" href="{url(site["domain"], "en", slug)}">'
    nav = "".join(
        f'<a href="{rel(lang, s)}">{esc(site["pages"][s][lang][0] if s != "index" else NAV[lang]["home"])}</a>'
        for s in site["pages"])
    langs = "".join(
        f'<a href="../{l}/{" " if False else ""}{"" if slug == "index" else slug + ".html"}" hreflang="{l}" lang="{l}">{l}</a>'
        for l in LANGS)
    ld = {"@context": "https://schema.org", "@type": "WebPage",
          "name": f"{title} — {site['name']}", "description": lead,
          "url": canonical, "inLanguage": lang,
          "isPartOf": {"@type": "WebSite", "name": site["name"],
                       "url": f"https://{site['domain']}/"},
          "publisher": {"@type": "Organization", "name": "ROUT"}}
    items = "".join(f"<li>{esc(p)}</li>" for p in points)
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} — {esc(site['name'])}</title>
<meta name="description" content="{esc(lead)}">
<link rel="canonical" href="{canonical}">
{hreflang}
<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False)}</script>
<style>:root{{--accent:{accent}}}{CSS}</style>
</head>
<body>
<header><span class="brand">{esc(site['name'])}</span><nav>{nav}</nav>
<span class="langs" aria-label="{esc(NAV[lang]['language'])}">{langs}</span></header>
<main><h1>{esc(title)}</h1><p class="lead">{esc(lead)}</p><ul>{items}</ul></main>
<footer>ROUT / Delplanche · rout-spec v0.1.0 · 0 cookies · 0 JavaScript · 0 external requests</footer>
</body>
</html>
"""

def root_page(site):
    accent = A[site["accentKey"]]["value"] if site["accentKey"] in A else A["ink"]["value"]
    hreflang = "".join(
        f'<link rel="alternate" hreflang="{l}" href="{url(site["domain"], l, "index")}">'
        for l in LANGS)
    hreflang += f'<link rel="alternate" hreflang="x-default" href="{url(site["domain"], "en", "index")}">'
    links = "".join(f'<li><a href="{l}/" hreflang="{l}" lang="{l}">{l.upper()}</a></li>' for l in LANGS)
    ld = {"@context": "https://schema.org", "@type": "WebSite", "name": site["name"],
          "url": f"https://{site['domain']}/",
          "publisher": {"@type": "Organization", "name": "ROUT"}}
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(site['name'])}</title>
<meta name="description" content="{esc(site['pages']['index']['en'][1])}">
<link rel="canonical" href="https://{site['domain']}/">
{hreflang}
<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False)}</script>
<style>:root{{--accent:{accent}}}{CSS}</style>
</head>
<body>
<header><span class="brand">{esc(site['name'])}</span></header>
<main><h1>{esc(site['name'])}</h1><p class="lead">{esc(site['pages']['index']['en'][1])}</p>
<ul>{links}</ul></main>
<footer>ROUT / Delplanche · rout-spec v0.1.0 · 0 cookies · 0 JavaScript · 0 external requests</footer>
</body>
</html>
"""

def build():
    sites_root = ROOT / "sites"
    if sites_root.exists():
        shutil.rmtree(sites_root)
    counts = {}
    for site in SITES:
        base = sites_root / site["dir"]
        n = 0
        for lang in LANGS:
            for slug in site["pages"]:
                p = base / lang / ("index.html" if slug == "index" else f"{slug}.html")
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(page(site, lang, slug), encoding="utf-8", newline="\n")
                n += 1
        (base / "index.html").write_text(root_page(site), encoding="utf-8", newline="\n")
        # sitemap with hreflang alternates
        urls = []
        for slug in site["pages"]:
            for lang in LANGS:
                alts = "".join(
                    f'<xhtml:link rel="alternate" hreflang="{l}" href="{url(site["domain"], l, slug)}"/>'
                    for l in LANGS)
                urls.append(f"<url><loc>{url(site['domain'], lang, slug)}</loc>{alts}</url>")
        (base / "sitemap.xml").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
            'xmlns:xhtml="http://www.w3.org/1999/xhtml">\n' + "\n".join(urls) + "\n</urlset>\n",
            encoding="utf-8", newline="\n")
        (base / "robots.txt").write_text(
            f"User-agent: *\nAllow: /\nSitemap: https://{site['domain']}/sitemap.xml\n",
            encoding="utf-8", newline="\n")
        # llms.txt + llms-full.txt
        lines = [f"# {site['name']}", "",
                 f"> {site['pages']['index']['en'][1]}", "",
                 "Attribution: ROUT / Delplanche. Spec: rout-spec v0.1.0.", "", "## Pages", ""]
        for slug in site["pages"]:
            lines.append(f"- [{site['pages'][slug]['en'][0]}]({url(site['domain'], 'en', slug)}): "
                         f"{site['pages'][slug]['en'][1]}")
        lines += ["", "## Languages", "",
                  "Every page exists in English, Nederlands, Français and Deutsch "
                  "under /en/, /nl/, /fr/ and /de/ with hreflang alternates.", ""]
        (base / "llms.txt").write_text("\n".join(lines), encoding="utf-8", newline="\n")
        full = [f"# {site['name']} — full text", "", "Attribution: ROUT / Delplanche.", ""]
        for slug in site["pages"]:
            for lang in LANGS:
                t, lead, points = site["pages"][slug][lang]
                full += [f"## {t} [{lang}]", "", f"URL: {url(site['domain'], lang, slug)}",
                         "", lead, ""] + [f"- {p}" for p in points] + [""]
        (base / "llms-full.txt").write_text("\n".join(full), encoding="utf-8", newline="\n")
        # security.txt + security-status.json
        wk = base / ".well-known"; wk.mkdir(parents=True, exist_ok=True)
        (wk / "security.txt").write_text(
            "Contact: https://rout.be/en/press.html\n"
            "Expires: 2027-12-29T00:00:00Z\n"
            "Preferred-Languages: en, nl, fr, de\n"
            f"Canonical: https://{site['domain']}/.well-known/security.txt\n"
            "Policy: https://docs.rout.be/en/origins.html\n",
            encoding="utf-8", newline="\n")
        (base / "security-status.json").write_text(json.dumps({
            "site": site["domain"], "specVersion": "0.1.0",
            "status": "static-skeleton-not-deployed",
            "cookies": 0, "javascript": 0, "externalRequests": 0,
            "languages": LANGS, "pagesPerLanguage": len(site["pages"]),
            "attribution": "ROUT / Delplanche"}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8", newline="\n")
        counts[site["dir"]] = n + 1
        print(site["dir"], "html:", n + 1)
    return counts

if __name__ == "__main__":
    print(build())
