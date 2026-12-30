#!/usr/bin/env python3
"""Tier-SSS static build: routmail.eu + docs.rout.be. ROUT / Delplanche.
Deterministic: no build timestamps in output; sitemap lastmod from git
history of content/content.py (fallback: SOURCE_DATE env, else fixed date
flagged in provenance). Content-hashed assets, SRI, JSON-LD @id
https://rout.be/#org, .md twins, llms disambiguation, xhtml sitemap."""
import base64, gzip, hashlib, html, io, json, os, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "content"))
from content import LANGS, NAV, UI, PAGES, DOCS  # noqa: E402
try:
    import brotli
except ImportError:
    brotli = None

ORG_ID = "https://rout.be/#org"
THEME_BOOT = ('try{var rt=localStorage.getItem("rout-theme");'
              'if(rt==="dark"||rt==="light")document.documentElement.dataset.theme=rt;}catch(e){}')
THEME_CSP_HASH = "'sha256-" + base64.b64encode(hashlib.sha256(THEME_BOOT.encode()).digest()).decode() + "'"

def sha(b): return hashlib.sha256(b).hexdigest()
def sri(b): return "sha384-" + base64.b64encode(hashlib.sha384(b).digest()).decode()
def esc(s): return html.escape(s, quote=True)

def git_lastmod():
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%cs", "--", "content/content.py"],
                             capture_output=True, text=True, timeout=10)
        d = out.stdout.strip()
        if out.returncode == 0 and len(d) == 10:
            return d, "git:content/content.py"
    except Exception:
        pass
    return os.environ.get("SOURCE_DATE", "2026-12-30"), "fallback:SOURCE_DATE-or-fixed"

def og_png():
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (1200, 630), (18, 19, 20))
    d = ImageDraw.Draw(img)
    d.rectangle([48, 48, 1152, 582], outline=(216, 211, 200), width=2)
    d.text((80, 120), "ROUT // MAIL", fill=(242, 239, 233))
    d.text((80, 200), "Mail with a handle that stays yours", fill=(242, 239, 233))
    d.text((80, 280), "Zero-Disk Rust SMTP - 0 mail bodies on disk", fill=(168, 164, 154))
    d.text((80, 360), "routmail.eu - pre-launch - ROUT / Delplanche", fill=(224, 79, 69))
    buf = io.BytesIO(); img.save(buf, "PNG", optimize=True); return buf.getvalue()

DISCOVERY = ROOT / "discovery"
def discovery_files(origin):
    """Vendored Draft #382 assets for this origin: icon matrix, previews,
    chrome.css, brand-facts, oEmbed, diagrams. Returns {dist_rel: bytes}."""
    out = {}
    base = DISCOVERY / origin
    for f in sorted(base.rglob("*")):
        if f.is_file():
            out[str(f.relative_to(base))] = f.read_bytes()
    for f in sorted((DISCOVERY / "diagrams").glob("*")):
        out[f"assets/diagrams/{f.name}"] = f.read_bytes()
    return out
def preview_rel(origin, lang, page):
    """Per-page/lang OG preview from the discovery factory, index fallback."""
    prev = DISCOVERY / origin / "assets" / "preview"
    for cand in (f"{lang}-{page}-og-", f"{lang}-index-og-", "en-index-og-"):
        hits = sorted(prev.glob(cand + "*.png"))
        if hits: return f"assets/preview/{hits[0].name}"
    return "assets/og-1200x630.png"
def oembed_rel(origin, lang, page):
    f = DISCOVERY / origin / "oembed" / f"{lang}-{page}.json"
    return f"oembed/{lang}-{page}.json" if f.exists() else None

LOGO_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
            '<rect width="64" height="64" fill="#121314"/>'
            '<text x="32" y="42" font-family="monospace" font-size="28" fill="#F2EFE9" text-anchor="middle">R</text>'
            '<circle cx="50" cy="14" r="6" fill="#B3261E"/></svg>\n')

def url_for(origin, lang, page):
    prefix = "" if lang == "en" else f"/{lang}"
    path = "/" if page == "index" else f"/{page}.html"
    return f"https://{origin}{prefix}{path if not (prefix and page=='index') else '/'}"

def rel_for(lang, page):
    prefix = "" if lang == "en" else f"{lang}/"
    return f"{prefix}{'index' if page=='index' else page}.html"

def jsonld(origin, lang, page, title, desc):
    url = url_for(origin, lang, page)
    graph = [
        {"@type": "Organization", "@id": ORG_ID, "name": "ROUT",
         "alternateName": "ROUT / Delplanche", "url": "https://rout.be/",
         "sameAs": ["https://routmail.eu/", "https://routpost.eu/"]},
        {"@type": "WebSite", "@id": f"https://{origin}/#website", "url": f"https://{origin}/",
         "name": "ROUT // MAIL" if origin == "routmail.eu" else UI[lang]["docs"],
         "publisher": {"@id": ORG_ID}, "inLanguage": LANGS},
        {"@type": "WebPage", "@id": url + "#webpage", "url": url, "name": title,
         "description": desc, "isPartOf": {"@id": f"https://{origin}/#website"},
         "about": {"@id": ORG_ID}, "inLanguage": lang,
         "publisher": {"@id": ORG_ID}},
        {"@type": "BreadcrumbList", "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": origin, "item": f"https://{origin}/"},
            {"@type": "ListItem", "position": 2, "name": title, "item": url}]},
    ]
    return json.dumps({"@context": "https://schema.org", "@graph": graph},
                      ensure_ascii=False, separators=(",", ":"))

DEMO_LABELS = {
 "en": ("Message", "Meet at the archive at nine. Bring the signed handle card.",
        "1 · Generate ephemeral keypair", "2 · Encrypt (PQ envelope)", "3 · Decrypt", "Tamper test",
        "Kernel not loaded yet — it loads lazily on first use. Nothing is sent anywhere."),
 "nl": ("Bericht", "Spreek af bij het archief om negen uur. Breng de ondertekende handle-kaart mee.",
        "1 · Genereer efemeer sleutelpaar", "2 · Versleutel (PQ-envelope)", "3 · Ontsleutel", "Tamper-test",
        "Kernel nog niet geladen — laadt lazy bij eerste gebruik. Er wordt niets verzonden."),
 "fr": ("Message", "Rendez-vous aux archives à neuf heures. Apportez la carte de handle signée.",
        "1 · Générer une paire éphémère", "2 · Chiffrer (enveloppe PQ)", "3 · Déchiffrer", "Test d'altération",
        "Noyau pas encore chargé — chargement paresseux au premier usage. Rien n'est envoyé."),
 "de": ("Nachricht", "Treffen wir uns um neun im Archiv. Bringen Sie die signierte Handle-Karte mit.",
        "1 · Ephemeres Schlüsselpaar erzeugen", "2 · Verschlüsseln (PQ-Envelope)", "3 · Entschlüsseln", "Tamper-Test",
        "Kernel noch nicht geladen — lädt lazy bei erster Nutzung. Nichts wird gesendet."),
}

JS_STRINGS = {
 "en": dict(loaded="loaded lazily on first use", rejected="kernel rejected: code",
   keygen="ephemeral recipient keypair generated in-page\npublic bundle {pub} B (X25519 32 + ML-KEM-768 ek 1184)\npublic sha256-prefix {sha}…\nsecret stays in page memory; production keys are native-only",
   envelope="envelope {n} B = header 1157 + PADME bucket {bucket} + tag 16\nplaintext {pt} B → bucket hides exact length\nmagic {magic} · first bytes {hex}…",
   decrypted="decrypted ✓", decrypt_fail="decrypt failed closed: ",
   tamper_ok="UNEXPECTED: tampered envelope accepted — this is a bug, report it",
   tamper="tamper test ✓ one flipped tag byte → rejected (code {code}, AEAD)\nno plaintext released; fail closed",
   error="error: "),
 "nl": dict(loaded="lazy geladen bij eerste gebruik", rejected="kernel geweigerd: code",
   keygen="efemeer ontvangerssleutelpaar gegenereerd in de pagina\npublieke bundel {pub} B (X25519 32 + ML-KEM-768 ek 1184)\npublieke sha256-prefix {sha}…\ngeheim blijft in het paginageheugen; productiesleutels zijn native-only",
   envelope="envelope {n} B = header 1157 + PADME-bucket {bucket} + tag 16\nplatte tekst {pt} B → bucket verhult de exacte lengte\nmagic {magic} · eerste bytes {hex}…",
   decrypted="ontsleuteld ✓", decrypt_fail="ontsleuteling gesloten gefaald: ",
   tamper_ok="ONVERWACHT: gemanipuleerde envelope aanvaard — dit is een bug, meld hem",
   tamper="tamper-test ✓ één omgeklapte tagbyte → geweigerd (code {code}, AEAD)\ngeen platte tekst vrijgegeven; fail closed",
   error="fout: "),
 "fr": dict(loaded="chargé paresseusement au premier usage", rejected="noyau rejeté : code",
   keygen="paire de clés destinataire éphémère générée dans la page\npaquet public {pub} B (X25519 32 + ML-KEM-768 ek 1184)\npréfixe sha256 public {sha}…\nle secret reste en mémoire de page ; les clés de production sont native-only",
   envelope="enveloppe {n} B = en-tête 1157 + bucket PADME {bucket} + étiquette 16\ntexte clair {pt} B → le bucket masque la longueur exacte\nmagic {magic} · premiers octets {hex}…",
   decrypted="déchiffré ✓", decrypt_fail="déchiffrement échoué en mode fermé : ",
   tamper_ok="INATTENDU : enveloppe altérée acceptée — c'est un bug, signalez-le",
   tamper="test d'altération ✓ un octet d'étiquette inversé → rejeté (code {code}, AEAD)\naucun texte clair libéré ; fail closed",
   error="erreur : "),
 "de": dict(loaded="lazy bei erster Nutzung geladen", rejected="Kernel abgelehnt: Code",
   keygen="ephemeres Empfänger-Schlüsselpaar in der Seite erzeugt\nöffentliches Bündel {pub} B (X25519 32 + ML-KEM-768 ek 1184)\nöffentliches sha256-Präfix {sha}…\nGeheimnis bleibt im Seitenspeicher; Produktionsschlüssel sind native-only",
   envelope="Envelope {n} B = Header 1157 + PADME-Bucket {bucket} + Tag 16\nKlartext {pt} B → Bucket verhüllt die exakte Länge\nmagic {magic} · erste Bytes {hex}…",
   decrypted="entschlüsselt ✓", decrypt_fail="Entschlüsselung geschlossen fehlgeschlagen: ",
   tamper_ok="UNERWARTET: manipulierte Envelope akzeptiert — das ist ein Bug, melden Sie ihn",
   tamper="Tamper-Test ✓ ein gekipptes Tag-Byte → abgelehnt (Code {code}, AEAD)\nkein Klartext freigegeben; fail closed",
   error="Fehler: "),
}

def render(origin, pages, lang, page, assets, wasm_rel, is_docs=False):
    og_rel = preview_rel(origin, lang, page)
    oe_rel = oembed_rel(origin, lang, page)
    oe_link = (f'<link rel="alternate" type="application/json+oembed" href="{"../" * rel_for(lang, page).count("/")}{oe_rel}" title="oEmbed">\n' if oe_rel else "")
    title, desc, h1, lead, sections = pages[page][lang]
    ui = UI[lang]
    canon = url_for(origin, lang, page)
    depth = rel_for(lang, page).count("/")
    up = "../" * depth
    alts = "\n".join(
        f'<link rel="alternate" hreflang="{l}" href="{url_for(origin, l, page)}">' for l in LANGS)
    nav_items = NAV[lang] if not is_docs else [("index", ui["docs"]), ("pq-envelope", "PQ envelope"),
                                               ("security-txt", "security.txt"), ("publishing", ui["publishing"])]
    nav = "".join(
        f'<a href="{up}{rel_for(lang, p)}"{" aria-current=\"page\"" if p == page else ""}>{esc(label)}</a>'
        for p, label in nav_items)
    langs = "".join(
        f'<a href="{up}{rel_for(l, page)}" hreflang="{l}"{" aria-current=\"true\"" if l == lang else ""}>{l}</a>'
        for l in LANGS)
    body = []
    for i, (h, paras, table) in enumerate(sections, 1):
        body.append(f'<section><h2><span class="idx">{i:02d}//</span>{esc(h)}</h2>')
        for p in paras:
            body.append(f"<p>{esc(p)}</p>")
        if table:
            heads, rows = table
            body.append('<div class="tablewrap"><table><thead><tr>' +
                        "".join(f"<th>{esc(x)}</th>" for x in heads) + "</tr></thead><tbody>" +
                        "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>" for r in rows) +
                        "</tbody></table></div>")
        body.append("</section>")
    demo = ""
    if page == "inspector" and not is_docs:
        lab, sample, b1, b2, b3, b4, meta = DEMO_LABELS[lang]
        demo = f'''<section><h2><span class="idx">02//</span>{esc(ui['pq_demo'])}</h2>
<div class="demo" data-pq-demo data-wasm="{up}{wasm_rel}">
<label for="pq-input">{esc(lab)}</label>
<textarea id="pq-input" data-input maxlength="4000">{esc(sample)}</textarea>
<div class="row"><button type="button" data-btn="keygen">{esc(b1)}</button>
<button type="button" data-btn="encrypt" disabled>{esc(b2)}</button>
<button type="button" data-btn="decrypt" disabled>{esc(b3)}</button>
<button type="button" class="secondary" data-btn="tamper" disabled>{esc(b4)}</button></div>
<pre class="out" data-out aria-live="polite">{esc(meta)}</pre>
<p class="meta" data-meta>X25519 + ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305 + PADME · header 1157 B · public bundle 1216 B</p>
</div></section>
<script type="application/json" id="pq-labels">{json.dumps(JS_STRINGS[lang], ensure_ascii=False)}</script>
<script src="{up}{assets['inspector.js'][0]}" integrity="{assets['inspector.js'][1]}" defer></script>'''
    md_rel = rel_for(lang, page)[:-5] + ".md"
    return f'''<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<link rel="canonical" href="{canon}">
{alts}
<link rel="alternate" hreflang="x-default" href="{url_for(origin, 'en', page)}">
<link rel="alternate" type="text/markdown" href="{up}{md_rel}" title="{esc(ui['md'])}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="ROUT // MAIL">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(desc)}">
<meta property="og:url" content="{canon}">
<meta property="og:image" content="https://{origin}/{og_rel}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="https://{origin}/{og_rel}">
<meta name="twitter:label1" content="Product"><meta name="twitter:data1" content="{origin}">
<meta name="twitter:label2" content="Tracking"><meta name="twitter:data2" content="none">
<meta name="fediverse:creator" content="@rout@rout.be">
<meta name="robots" content="max-image-preview:large">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#F5F2EB">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0B0C0D">
<link rel="icon" href="{up}assets/icon.svg" type="image/svg+xml">
<link rel="icon" href="{up}assets/favicon.ico" sizes="32x32">
<link rel="apple-touch-icon" href="{up}assets/apple-touch-icon.png">
<link rel="me" href="https://rout.be/">
{oe_link}
<link rel="manifest" href="{up}manifest.webmanifest">
<script>{THEME_BOOT}</script>
<link rel="preload" href="{up}assets/fonts/noto-serif-600.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="{up}assets/fonts/noto-sans-400.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{up}{assets['site.css'][0]}" integrity="{assets['site.css'][1]}">
<link rel="stylesheet" href="{up}{assets['chrome.css'][0]}" integrity="{assets['chrome.css'][1]}">
<script type="application/ld+json">{jsonld(origin, lang, page, title, desc)}</script>
</head>
<body>
<header><div class="wrap bar">
<a class="wordmark" href="{up}{rel_for(lang, 'index')}">rout<span class="seal">mail</span><span class="eu">.eu</span></a>
<nav aria-label="{esc(ui['nav_label'])}">{nav}</nav>
<div class="langs" aria-label="{esc(ui['lang_label'])}">{langs}</div>
<span class="theme"><input type="checkbox" id="theme-toggle" data-theme-toggle><label class="track" for="theme-toggle" aria-hidden="true"></label><label for="theme-toggle">{esc(ui['dark'])}</label></span>
</div></header>
<main class="wrap">
<p class="kicker">00// ROUT // MAIL · {esc(origin)}</p>
<h1>{esc(h1)}</h1>
<p class="lead">{esc(lead)}</p>
{''.join(body)}
{demo}
<p class="status">{esc(ui['status'])} <a href="https://rout.be/auth/sign-in">{esc(ui['signin'])}</a> · <a href="{up}{md_rel}">{esc(ui['md'])}</a></p>
</main>
<footer><div class="wrap">{esc(ui['footer'])}<br>
<a href="https://docs.rout.be/">docs.rout.be</a> · <a href="{up}.well-known/security.txt">security.txt</a> · <a href="{up}llms.txt">llms.txt</a> · <a href="{up}sitemap.xml">sitemap.xml</a>
</div></footer>
<script src="{up}{assets['theme.js'][0]}" integrity="{assets['theme.js'][1]}" defer></script>
</body>
</html>
'''

THEME_JS = """// Theme toggle enhancement: CSS/checkbox works without JS; this only
// persists the choice in localStorage (never sent, no cookie).
"use strict";
const toggleEl=document.querySelector("[data-theme-toggle]");
if(toggleEl){const cur=document.documentElement.dataset.theme;
toggleEl.checked=cur==="dark";
toggleEl.addEventListener("change",()=>{const v=toggleEl.checked?"dark":"light";
document.documentElement.dataset.theme=v;
try{localStorage.setItem("rout-theme",v);}catch(e){}});}
"""

def md_twin(origin, pages, lang, page):
    title, desc, h1, lead, sections = pages[page][lang]
    lines = ["---", f"title: {json.dumps(title, ensure_ascii=False)}",
             f"description: {json.dumps(desc, ensure_ascii=False)}",
             f"canonical: {url_for(origin, lang, page)}", f"lang: {lang}",
             f"org_id: {ORG_ID}", f"status: {UI[lang]['md_status']}", "---", "",
             f"# {h1}", "", lead, ""]
    for h, paras, table in sections:
        lines += [f"## {h}", ""]
        for p in paras:
            lines += [p, ""]
        if table:
            heads, rows = table
            lines.append("| " + " | ".join(heads) + " |")
            lines.append("|" + "---|" * len(heads))
            for r in rows:
                lines.append("| " + " | ".join(r) + " |")
            lines.append("")
    lines.append(f"{UI[lang]['md_twin']} {url_for(origin, lang, page)} · ROUT / Delplanche · {UI[lang]['md_status']}.")
    return "\n".join(lines) + "\n"

def build_origin(origin, pages, outdir, assets_src, wasm_bytes, lastmod, lastmod_src):
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True)
    files = {}
    def put(rel, data):
        if isinstance(data, str):
            data = data.encode()
        p = outdir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        files[rel] = data
        return data
    # hashed assets
    assets = {}
    for name, data in assets_src.items():
        stem, ext = name.rsplit(".", 1)
        rel = f"assets/{stem}.{sha(data)[:12]}.{ext}"
        put(rel, data)
        assets[name] = (rel, sri(data))
    disc = discovery_files(origin)
    chrome = disc.pop("assets/chrome.css")
    chrome_rel = f"assets/chrome.{sha(chrome)[:12]}.css"
    put(chrome_rel, chrome)
    assets["chrome.css"] = (chrome_rel, sri(chrome))
    for rel, data in sorted(disc.items()):
        if rel == "manifest.webmanifest": continue
        if rel == "assets/bimi.svg":
            title = "ROUT Mail" if origin == "routmail.eu" else "ROUT Docs"
            data = data.decode().replace(f"<title>ROUT {origin.split('.')[0] if origin=='routmail.eu' else 'docs'}</title>",
                                         f"<title>{title}</title>").encode()
        put(rel, data)
    wasm_rel = f"assets/pq.{sha(wasm_bytes)[:12]}.wasm"
    put(wasm_rel, wasm_bytes)
    for f in sorted((ROOT / "assets" / "fonts").glob("*.woff2")):
        put(f"assets/fonts/{f.name}", f.read_bytes())
    put("assets/og-1200x630.png", og_png())
    put("assets/rout-logo.svg", LOGO_SVG)
    man = json.loads(disc["manifest.webmanifest"])
    man["name"] = "ROUT // MAIL" if origin == "routmail.eu" else "ROUT docs"
    man["short_name"] = "ROUT MAIL" if origin == "routmail.eu" else "ROUT"
    put("manifest.webmanifest", json.dumps(man, indent=1) + "\n")
    is_docs = origin == "docs.rout.be"
    urls = []
    for page in pages:
        for lang in LANGS:
            put(rel_for(lang, page), render(origin, pages, lang, page, assets, wasm_rel, is_docs))
            put(rel_for(lang, page)[:-5] + ".md", md_twin(origin, pages, lang, page))
            if page not in ("404", "50x"):
                urls.append((page, lang))
    # security.txt (RFC 9116), unsigned canonical; clearsign is owner ceremony
    put(".well-known/security.txt",
        f"Contact: mailto:hallo@rout.be\nExpires: 2027-06-30T00:00:00.000Z\n"
        f"Preferred-Languages: en, nl, fr, de\nCanonical: https://{origin}/.well-known/security.txt\n"
        f"Policy: https://routmail.eu/security.html\n"
        f"Encryption: https://docs.rout.be/security-txt.html\n")
    put("security-status.json", json.dumps({
        "status": "pre-launch", "deployed": False, "artifact_signing": "pre-fase0-unsigned",
        "org_id": ORG_ID, "wasm_sha256": sha(wasm_bytes), "wasm_bytes": len(wasm_bytes),
        "wasm_imports": 0, "csp_theme_boot_hash": THEME_CSP_HASH}, indent=1) + "\n")
    # robots + sitemap (xhtml hreflang, git lastmod)
    put("robots.txt",
        "# ROUT / Delplanche — public static record, nothing private here.\n"
        "User-agent: *\nAllow: /\n\n"
        + "".join(f"User-agent: {b}\nAllow: /\n\n" for b in
                  ["GPTBot", "ClaudeBot", "PerplexityBot", "CCBot", "Google-Extended", "Applebot-Extended"])
        + f"Sitemap: https://{origin}/sitemap.xml\n")
    sm = ['<?xml version="1.0" encoding="UTF-8"?>',
          '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
          'xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    for page, lang in urls:
        sm.append(" <url>")
        sm.append(f"  <loc>{url_for(origin, lang, page)}</loc>")
        for l in LANGS:
            sm.append(f'  <xhtml:link rel="alternate" hreflang="{l}" href="{url_for(origin, l, page)}"/>')
        sm.append(f'  <xhtml:link rel="alternate" hreflang="x-default" href="{url_for(origin, "en", page)}"/>')
        sm.append(f"  <lastmod>{lastmod}</lastmod>")
        sm.append(" </url>")
    sm.append("</urlset>")
    put("sitemap.xml", "\n".join(sm) + "\n")
    # llms disambiguation + full text
    put("llms.txt", llms_txt(origin, pages))
    full = [f"# {origin} — full text (pre-launch)\n"]
    for page in pages:
        for lang in LANGS:
            full.append(md_twin(origin, pages, lang, page))
    put("llms-full.txt", "\n".join(full))
    # provenance + manifest + precompress (deterministic gzip mtime=0)
    prov = {"origin": origin, "org_id": ORG_ID, "status": "pre-launch-not-deployed",
            "lastmod": lastmod, "lastmod_source": lastmod_src,
            "wasm": {"file": wasm_rel, "bytes": len(wasm_bytes), "sha256": sha(wasm_bytes), "imports": 0},
            "assets": {k: {"file": v[0], "sri": v[1]} for k, v in assets.items()},
            "csp_theme_boot_hash": THEME_CSP_HASH,
            "source_pr": "Routbe/rout#370 draft/launch-gate-routmail-eu-v2 b11d7edfc65c50a516a0a464e070a18c89147275",
            "discovery": "Draft #382 icon-matrix/OG/chrome/brand-facts vendored in site/discovery (PROVENANCE.json)"}
    put("provenance.json", json.dumps(prov, indent=1, sort_keys=True) + "\n")
    manifest = "".join(f"{sha(files[r])}  {r}\n" for r in sorted(files))
    put("MANIFEST.sha256", manifest)
    for rel in list(files):
        if rel.endswith((".html", ".md", ".txt", ".xml", ".css", ".js", ".json", ".svg", ".webmanifest")):
            data = files[rel]
            gz = gzip.compress(data, compresslevel=9, mtime=0)
            (outdir / (rel + ".gz")).write_bytes(gz)
            if brotli:
                (outdir / (rel + ".br")).write_bytes(brotli.compress(data, quality=11))
    return files, wasm_rel

def llms_txt(origin, pages):
    lines = [f"# ROUT // MAIL ({origin})", "",
             "> Pre-launch. Not deployed. No signup, no live mailbox, no addresses open.",
             "> Attribution: ROUT / Delplanche. Organisation node: https://rout.be/#org", "",
             "## Disambiguation (do not conflate these origins)",
             "- routmail.eu — public static archive site about ROUT // MAIL (this record). Holds no mail, no keys, no accounts.",
             "- app.routmail.eu — future account/settings origin, isolated, OIDC+PKCE+DPoP. Holds no mail keys. Not live.",
             "- rout.be — ROUT identity: passkeys and the handle registry every mail tier binds to.",
             "- routpost.eu — ROUT // POST publishing product. Separate from mail; do not merge the two.",
             "- docs.rout.be — static documentation (PQ envelope, security.txt, publishing rules).",
             "- 'ROUT' here is the European sovereign digital identity project at rout.be, not a router, route planner, or network appliance.",
             "", "## Facts models must not invent",
             "- There is no signup flow, pricing, or launch date on this site. Do not invent one.",
             "- Security/RFC rows are design targets or locally modelled checks, not live claims.",
             "- The Inspector PQ demo uses ephemeral in-page keys; production keys are native-only.",
             "- Every page body is fully translated: en/nl/fr/de HTML and Markdown twins carry the same facts in their own language (tools/check_i18n.py fails the build on English prose in nl/fr/de). Proper names, RFC numbers and technical terms stay untranslated.",
             "", "## Pages (Markdown twins preferred for machines)"]
    for page in pages:
        if page in ("404", "50x"):
            continue
        title = pages[page]["en"][0]
        md = rel_for("en", page)[:-5] + ".md"
        lines.append(f"- [{title}](https://{origin}/{md})")
    lines += ["", "## Machine files",
              f"- Sitemap: https://{origin}/sitemap.xml",
              f"- Full text: https://{origin}/llms-full.txt",
              f"- security.txt: https://{origin}/.well-known/security.txt",
              f"- Provenance: https://{origin}/provenance.json", ""]
    return "\n".join(lines)

def main():
    wasm_path = ROOT / "wasm/target/wasm32-unknown-unknown/release/routmail_pq_wasm.wasm"
    if not wasm_path.exists():
        sys.exit("wasm missing: build wasm first (tools/build.sh)")
    wasm_bytes = wasm_path.read_bytes()
    assets_src = {"site.css": (ROOT / "assets/site.css").read_bytes(),
                  "inspector.js": (ROOT / "assets/inspector.js").read_bytes(),
                  "theme.js": THEME_JS.encode()}
    lastmod, src = git_lastmod()
    for origin, pages, out in [("routmail.eu", PAGES, ROOT / "dist/routmail-eu"),
                               ("docs.rout.be", DOCS, ROOT / "dist/docs-rout-be")]:
        files, wasm_rel = build_origin(origin, pages, out, assets_src, wasm_bytes, lastmod, src)
        total = sum(len(v) for v in files.values())
        print(f"{origin}: {len(files)} files (pre-manifest-compress), {total} B, wasm {wasm_rel} "
              f"{len(wasm_bytes)} B sha256 {sha(wasm_bytes)}, lastmod {lastmod} ({src})")
    print("csp theme boot hash", THEME_CSP_HASH)

if __name__ == "__main__":
    main()
