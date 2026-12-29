#!/usr/bin/env python3
"""Deterministic static builder for rout-web-public (routmail.eu + routpost.eu).

Stdlib only. No clock, no randomness, no network: the same source always
produces byte-identical output, which the manifest and the double-build
validator prove. Generated output is committed under public/ so reviewers
see exactly what would be served; CI rebuilds and diffs (zero drift).
"""
import argparse
import hashlib
import html
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LANGS = ["en", "nl", "fr", "de"]


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def esc(text):
    return html.escape(text, quote=True)


def page_path(lang, slug):
    parts = []
    if lang != "en":
        parts.append(lang)
    if slug != "index":
        parts.append(slug)
    return "/" + ("/".join(parts) + "/" if parts else "")


def file_path(out, domain, lang, slug):
    rel = page_path(lang, slug).strip("/")
    base = out / domain
    return (base / rel / "index.html") if rel else (base / "index.html")


# --- design tokens -> CSS -------------------------------------------------

def render_css(tokens):
    def vars_block(colors):
        lines = []
        for name in sorted(colors):
            lines.append(f"  --{name}:{colors[name]};")
        return "\n".join(lines)

    space = tokens["space"]
    typ = tokens["type"]
    return f"""/* Generated from design-tokens.json by tools/build.py. Do not edit. */
:root{{
{vars_block(tokens["color"])}
  --radius:{tokens["radius"]};
  --bw:{tokens["borderWidth"]};
  --bwh:{tokens["borderWidthHeavy"]};
  --sans:{tokens["fontSans"]};
  --mono:{tokens["fontMono"]};
  --measure:{tokens["measure"]};
}}
@media (prefers-color-scheme:dark){{
:root{{
{vars_block(tokens["colorDark"])}
}}
}}
*{{box-sizing:border-box;border-radius:var(--radius)}}
html{{margin:0;padding:0}}
body{{margin:0;background:var(--paper);color:var(--ink);font-family:var(--sans);font-size:{typ["body"]};line-height:1.55}}
a{{color:var(--ink);text-underline-offset:0.2em}}
a:focus-visible{{outline:3px solid var(--ink);outline-offset:2px}}
.skip{{position:absolute;left:-9999px;top:0;background:var(--ink);color:var(--paper);padding:{space["2"]} {space["4"]}}}
.skip:focus{{left:0}}
.banner{{background:var(--ink);color:var(--paper);font-family:var(--mono);font-size:{typ["small"]};padding:{space["3"]} {space["4"]};text-transform:uppercase;letter-spacing:0.04em}}
.wrap{{max-width:var(--measure);margin:0 auto;padding:0 {space["4"]}}}
header.site{{border-bottom:var(--bwh) solid var(--ink);padding:{space["6"]} 0 {space["4"]}}}
.lockup{{display:flex;align-items:center;gap:{space["4"]};text-decoration:none}}
.lockup svg{{width:3rem;height:3rem;flex:none}}
.lockup .word{{font-family:var(--mono);font-size:clamp(1.5rem,5vw,2.5rem);font-weight:700;letter-spacing:0.02em}}
nav.pages{{display:flex;flex-wrap:wrap;gap:0;margin-top:{space["6"]};border:var(--bw) solid var(--ink)}}
nav.pages a{{font-family:var(--mono);font-size:{typ["label"]};text-transform:uppercase;letter-spacing:0.06em;text-decoration:none;padding:{space["3"]} {space["4"]};border-right:var(--bw) solid var(--ink)}}
nav.pages a:last-child{{border-right:0}}
nav.pages a[aria-current="page"]{{background:var(--ink);color:var(--paper)}}
.langs{{display:flex;flex-wrap:wrap;gap:{space["4"]};margin-top:{space["4"]};font-family:var(--mono);font-size:{typ["small"]}}}
.langs a[aria-current="true"]{{font-weight:700;text-decoration:none;border-bottom:var(--bwh) solid var(--ink)}}
main{{padding:{space["12"]} 0}}
.kicker{{font-family:var(--mono);font-size:{typ["label"]};text-transform:uppercase;letter-spacing:0.12em;border:var(--bw) solid var(--ink);display:inline-block;padding:{space["1"]} {space["3"]}}}
h1{{font-size:{typ["h1"]};line-height:1.05;margin:{space["6"]} 0;letter-spacing:-0.01em}}
.lede{{font-size:1.25rem;line-height:1.5;max-width:44rem}}
figure.diagram{{margin:{space["12"]} 0;border:var(--bw) solid var(--ink);padding:{space["6"]};background:var(--white)}}
figure.diagram svg{{width:100%;height:auto;display:block}}
figcaption{{font-family:var(--mono);font-size:{typ["label"]};text-transform:uppercase;letter-spacing:0.08em;margin-top:{space["4"]};color:var(--gray-700)}}
section.block{{border-top:var(--bw) solid var(--ink);padding:{space["8"]} 0;display:grid;grid-template-columns:1fr;gap:{space["4"]}}}
@media (min-width:48rem){{section.block{{grid-template-columns:16rem 1fr}}}}
section.block h2{{font-size:{typ["h2"]};margin:0;line-height:1.2}}
section.block p{{margin:0;max-width:44rem}}
.nonclaims{{border:var(--bwh) solid var(--ink);padding:{space["6"]};margin:{space["12"]} 0}}
.nonclaims h2{{font-family:var(--mono);font-size:{typ["label"]};text-transform:uppercase;letter-spacing:0.12em;margin:0 0 {space["4"]}}}
.nonclaims ul{{margin:0;padding-left:{space["6"]}}}
footer.site{{border-top:var(--bwh) solid var(--ink);padding:{space["8"]} 0 {space["12"]};font-family:var(--mono);font-size:{typ["small"]}}}
footer.site p{{margin:0 0 {space["3"]}}}
@media print{{.banner,nav.pages,.langs,.skip{{display:none}}body{{background:var(--white)}}}}
"""


# --- brand ----------------------------------------------------------------

SYMBOL_PATHS = (
    '<rect x="64" y="48" width="32" height="160"/>'
    '<rect x="64" y="48" width="96" height="32"/>'
    '<rect x="128" y="48" width="32" height="80"/>'
    '<rect x="64" y="96" width="96" height="32"/>'
    '<polygon points="112,128 144,128 192,208 152,208"/>'
)


def bimi_svg():
    """BIMI SVG Tiny P/S: version 1.2, baseProfile tiny-ps, title first,
    square, monochrome (black + white), no script/external refs."""
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" '
        'baseProfile="tiny-ps" width="256" height="256" viewBox="0 0 256 256">'
        "<title>ROUT</title><desc>ROUT brand mark</desc>"
        '<rect width="256" height="256" fill="#000000"/>'
        f'<g fill="#ffffff">{SYMBOL_PATHS}</g></svg>\n'
    )


def lockup_svg(lockup):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="640" height="160" '
        'viewBox="0 0 640 160" role="img" aria-label="' + esc(lockup) + '">'
        f"<title>{esc(lockup)}</title>"
        '<rect width="160" height="160" fill="#000000"/>'
        '<g fill="#ffffff" transform="scale(0.625)">' + SYMBOL_PATHS + "</g>"
        '<text x="192" y="102" font-family="monospace" font-size="56" '
        f'font-weight="bold" fill="#0a0a0a">{esc(lockup)}</text></svg>\n'
    )


def favicon_svg():
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">'
        "<title>ROUT</title>"
        '<rect width="256" height="256" fill="#000000"/>'
        f'<g fill="#ffffff">{SYMBOL_PATHS}</g></svg>\n'
    )


def inline_symbol():
    return (
        '<svg viewBox="0 0 256 256" aria-hidden="true" focusable="false">'
        '<rect width="256" height="256" fill="currentColor"/>'
        '<g fill="var(--paper)">' + SYMBOL_PATHS + "</g></svg>"
    )


def diagram_svg(labels, aria):
    """Deterministic inline flow diagram: boxes + arrows, monochrome."""
    n = len(labels)
    w = 960
    gap = 48
    box_w = (w - gap * (n - 1)) // n
    parts = [
        f'<svg viewBox="0 0 {w} 160" role="img" aria-label="{esc(aria)}">'
    ]
    for i, label in enumerate(labels):
        x = i * (box_w + gap)
        fill = "#0a0a0a" if i == 0 else "#ffffff"
        text_fill = "#f4f4f4" if i == 0 else "#0a0a0a"
        parts.append(
            f'<rect x="{x}" y="32" width="{box_w}" height="96" fill="{fill}" '
            f'stroke="#0a0a0a" stroke-width="4"/>'
        )
        words = label.split()
        lines, cur = [], ""
        for word in words:
            trial = (cur + " " + word).strip()
            if len(trial) > 16 and cur:
                lines.append(cur)
                cur = word
            else:
                cur = trial
        if cur:
            lines.append(cur)
        start_y = 88 - (len(lines) - 1) * 13
        for j, line in enumerate(lines):
            parts.append(
                f'<text x="{x + box_w // 2}" y="{start_y + j * 26}" '
                f'text-anchor="middle" font-family="monospace" font-size="21" '
                f'fill="{text_fill}">{esc(line)}</text>'
            )
        if i < n - 1:
            ax = x + box_w + 6
            parts.append(
                f'<line x1="{ax}" y1="80" x2="{ax + gap - 18}" y2="80" '
                f'stroke="#0a0a0a" stroke-width="4"/>'
                f'<polygon points="{ax + gap - 18},68 {ax + gap - 2},80 '
                f'{ax + gap - 18},92" fill="#0a0a0a"/>'
            )
    parts.append("</svg>")
    return "".join(parts)


# --- metadata -------------------------------------------------------------

def site_graph(domain, lockup):
    return [
        {
            "@id": "https://rout.be/#organization",
            "@type": "Organization",
            "name": "ROUT",
            "url": "https://rout.be/",
            "parentOrganization": {"@id": "https://rout.be/#delplanche"},
        },
        {
            "@id": "https://rout.be/#delplanche",
            "@type": "Organization",
            "name": "Delplanche",
        },
        {
            "@id": f"https://{domain}/#website",
            "@type": "WebSite",
            "name": lockup,
            "url": f"https://{domain}/",
            "publisher": {"@id": "https://rout.be/#organization"},
            "inLanguage": LANGS,
        },
    ]


def page_jsonld(domain, lockup, lang, slug, page, updated):
    canonical = f"https://{domain}{page_path(lang, slug)}"
    graph = site_graph(domain, lockup)
    graph.append(
        {
            "@id": canonical + "#webpage",
            "@type": "WebPage",
            "url": canonical,
            "name": page["title"],
            "description": page["description"],
            "inLanguage": lang,
            "dateModified": updated,
            "isPartOf": {"@id": f"https://{domain}/#website"},
            "about": {"@id": "https://rout.be/#organization"},
            "publisher": {"@id": "https://rout.be/#organization"},
        }
    )
    crumbs = [
        {
            "@type": "ListItem",
            "position": 1,
            "name": lockup,
            "item": f"https://{domain}{page_path(lang, 'index')}",
        }
    ]
    if slug != "index":
        crumbs.append(
            {
                "@type": "ListItem",
                "position": 2,
                "name": page["title"],
                "item": canonical,
            }
        )
    graph.append(
        {
            "@id": canonical + "#breadcrumb",
            "@type": "BreadcrumbList",
            "itemListElement": crumbs,
        }
    )
    doc = {"@context": "https://schema.org", "@graph": graph}
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1)


# --- page rendering -------------------------------------------------------

def render_page(site_key, site, lang, slug, page, ui_doc):
    domain = site["domain"]
    lockup = site["lockup"]
    ui = ui_doc["ui"][lang]
    updated = ui_doc["updated"]
    canonical = f"https://{domain}{page_path(lang, slug)}"
    alternates = "\n".join(
        f'<link rel="alternate" hreflang="{alt}" '
        f'href="https://{domain}{page_path(alt, slug)}">'
        for alt in LANGS
    )
    alternates += (
        f'\n<link rel="alternate" hreflang="x-default" '
        f'href="https://{domain}{page_path("en", slug)}">'
    )
    nav = "".join(
        f'<a href="{page_path(lang, s)}"'
        + (' aria-current="page"' if s == slug else "")
        + f'>{esc(ui["nav"][s])}</a>'
        for s in site["pages"]
    )
    langs_nav = "".join(
        f'<a href="{page_path(alt, slug)}" hreflang="{alt}" lang="{alt}"'
        + (' aria-current="true"' if alt == lang else "")
        + f'>{esc(ui_doc["langNames"][alt])}</a>'
        for alt in LANGS
    )
    sections = "\n".join(
        f'<section class="block"><h2>{esc(h)}</h2><p>{esc(p)}</p></section>'
        for h, p in page["sections"]
    )
    nonclaims = "".join(
        f"<li>{esc(item)}</li>" for item in site["nonClaims"][lang]
    )
    other = "routpost" if site_key == "routmail" else "routmail"
    other_site = ui_doc["sites"][other]
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(page["title"])}</title>
<meta name="description" content="{esc(page["description"])}">
<meta name="robots" content="index, follow">
<meta name="theme-color" content="#0a0a0a">
<link rel="canonical" href="{canonical}">
{alternates}
<meta property="og:type" content="website">
<meta property="og:site_name" content="{esc(lockup)}">
<meta property="og:title" content="{esc(page["title"])}">
<meta property="og:description" content="{esc(page["description"])}">
<meta property="og:url" content="{canonical}">
<meta property="og:locale" content="{lang}">
<meta name="twitter:card" content="summary">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/site.css">
<script type="application/ld+json">
{page_jsonld(domain, lockup, lang, slug, page, updated)}
</script>
</head>
<body>
<a class="skip" href="#main">{esc(ui["skip"])}</a>
<div class="banner">{esc(ui["banner"])}</div>
<div class="wrap">
<header class="site">
<a class="lockup" href="{page_path(lang, "index")}">{inline_symbol()}<span class="word">{esc(lockup)}</span></a>
<nav class="pages" aria-label="{esc(lockup)}">{nav}</nav>
<div class="langs" aria-label="{esc(ui["language"])}">{langs_nav}</div>
</header>
<main id="main">
<span class="kicker">{esc(domain)} / {esc(ui["nav"][slug])}</span>
<h1>{esc(page["title"])}</h1>
<p class="lede">{esc(page["lede"])}</p>
<figure class="diagram">{diagram_svg(page["diagram"], ui["diagram"] + ": " + " → ".join(page["diagram"]))}<figcaption>{esc(ui["diagram"])} — {esc(" → ".join(page["diagram"]))}</figcaption></figure>
{sections}
<aside class="nonclaims"><h2>{esc(ui["nonClaimsTitle"])}</h2><ul>{nonclaims}</ul></aside>
</main>
<footer class="site">
<p>{esc(ui["footerAttribution"])} — {esc(lockup)} — {esc(domain)}</p>
<p>{esc(ui["footerStatic"])}</p>
<p>{esc(ui["footerCanonical"])}: <a href="https://rout.be/">rout.be</a> · <a href="https://{other_site["domain"]}/">{esc(other_site["lockup"])}</a> · <a href="/.well-known/security-status.json">{esc(ui["statusLink"])}</a> · <a href="/llms.txt">llms.txt</a></p>
<p>{esc(ui["updatedLabel"])}: {updated}</p>
</footer>
</div>
</body>
</html>
"""


def render_llms(site_key, site, ui_doc, contents):
    domain = site["domain"]
    lines = [
        f"# {site['lockup']} ({domain})",
        "",
        "> Design description only. Hard non-claims:",
    ]
    lines += [f"> - {item}" for item in site["nonClaims"]["en"]]
    lines += [
        "",
        "Canonical product site: https://rout.be/",
        f"Machine-readable status: https://{domain}/.well-known/security-status.json",
        f"Full text: https://{domain}/llms-full.txt",
        "",
        "## Pages (English; nl/fr/de translations at /nl/ /fr/ /de/)",
        "",
    ]
    for slug in site["pages"]:
        page = contents[site_key]["en"]["pages"][slug]
        lines.append(
            f"- [{page['title']}](https://{domain}{page_path('en', slug)}): "
            f"{page['description']}"
        )
    lines.append("")
    return "\n".join(lines)


def render_llms_full(site_key, site, ui_doc, contents):
    domain = site["domain"]
    out = [f"# {site['lockup']} ({domain}) — full text", ""]
    out.append("Hard non-claims:")
    out += [f"- {item}" for item in site["nonClaims"]["en"]]
    out.append("")
    for lang in LANGS:
        for slug in site["pages"]:
            page = contents[site_key][lang]["pages"][slug]
            out.append(f"## [{lang}] {page['title']}")
            out.append(f"URL: https://{domain}{page_path(lang, slug)}")
            out.append("")
            out.append(page["lede"])
            out.append("")
            for heading, body in page["sections"]:
                out.append(f"### {heading}")
                out.append(body)
                out.append("")
    return "\n".join(out)


def render_sitemap(site, ui_doc):
    domain = site["domain"]
    updated = ui_doc["updated"]
    urls = []
    for lang in LANGS:
        for slug in site["pages"]:
            loc = f"https://{domain}{page_path(lang, slug)}"
            alts = "".join(
                f'<xhtml:link rel="alternate" hreflang="{alt}" '
                f'href="https://{domain}{page_path(alt, slug)}"/>'
                for alt in LANGS
            )
            alts += (
                f'<xhtml:link rel="alternate" hreflang="x-default" '
                f'href="https://{domain}{page_path("en", slug)}"/>'
            )
            urls.append(
                f"<url><loc>{loc}</loc><lastmod>{updated}</lastmod>{alts}</url>"
            )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
        'xmlns:xhtml="http://www.w3.org/1999/xhtml">\n'
        + "\n".join(urls)
        + "\n</urlset>\n"
    )


def render_security_status(site, ui_doc):
    doc = {
        "schema": "rout.security-status/v1",
        "domain": site["domain"],
        "status": "draft-not-live",
        "phase": "1",
        "mail": site["mailMode"],
        "signup": False,
        "cookies": False,
        "javascript": False,
        "trackers": False,
        "externalRequests": False,
        "organization": "ROUT",
        "publisher": "Delplanche",
        "canonical": "https://rout.be/",
        "updated": ui_doc["updated"],
        "generated": "static-generated",
    }
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def build(out_dir, root=None):
    root = pathlib.Path(root) if root else ROOT
    ui_doc = load_json(root / "content" / "ui.json")
    tokens = load_json(root / "design-tokens.json")
    contents = {}
    for site_key in ui_doc["sites"]:
        contents[site_key] = {
            lang: load_json(root / "content" / f"{site_key}.{lang}.json")
            for lang in LANGS
        }
    css = render_css(tokens)
    written = {}

    def put(path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        data = text.encode("utf-8")
        path.write_bytes(data)
        written[path.relative_to(out_dir).as_posix()] = data

    for site_key, site in sorted(ui_doc["sites"].items()):
        domain = site["domain"]
        base = out_dir / domain
        put(base / "assets" / "site.css", css)
        put(base / "brand" / "bimi.svg", bimi_svg())
        put(base / "brand" / "lockup.svg", lockup_svg(site["lockup"]))
        put(base / "favicon.svg", favicon_svg())
        put(base / "llms.txt", render_llms(site_key, site, ui_doc, contents))
        put(
            base / "llms-full.txt",
            render_llms_full(site_key, site, ui_doc, contents),
        )
        put(base / "sitemap.xml", render_sitemap(site, ui_doc))
        put(
            base / "robots.txt",
            f"User-agent: *\nAllow: /\nSitemap: https://{domain}/sitemap.xml\n",
        )
        put(
            base / ".well-known" / "security-status.json",
            render_security_status(site, ui_doc),
        )
        graph = {"@context": "https://schema.org",
                 "@graph": site_graph(domain, site["lockup"])}
        put(
            base / ".well-known" / "graph.jsonld",
            json.dumps(graph, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        )
        for lang in LANGS:
            for slug in site["pages"]:
                page = contents[site_key][lang]["pages"][slug]
                put(
                    file_path(out_dir, domain, lang, slug),
                    render_page(site_key, site, lang, slug, page, ui_doc),
                )
    manifest_lines = []
    for rel in sorted(written):
        digest = hashlib.sha256(written[rel]).hexdigest()
        manifest_lines.append(f"{digest}  {rel}")
    manifest = "\n".join(manifest_lines) + "\n"
    (out_dir / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
    return written, manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=str(ROOT / "public"),
        help="output directory (default: public/ beside this tool)",
    )
    args = parser.parse_args(argv)
    out = pathlib.Path(args.out)
    written, _ = build(out)
    print(f"built {len(written)} files + MANIFEST.sha256 into {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
