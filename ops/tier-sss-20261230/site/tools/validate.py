#!/usr/bin/env python3
"""Tier-SSS validator: fails closed. ROUT / Delplanche.
Checks both dist origins: page/md counts, JSON-LD @id, canonical/hreflang,
SRI, no external refs, no private name, sitemap xhtml+lastmod, robots,
llms disambiguation, security.txt, manifest hashes, compare 4-lang,
inspector lazy wasm wiring, toggle markup, CLS preconditions in CSS,
and the i18n gate (tools/check_i18n.py): 0 English blocks on nl/fr/de."""
import hashlib, json, re, subprocess, sys
import xml.etree.ElementTree as ET
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
ORG = "https://rout.be/#org"
checks = []
def check(name, ok, detail=""):
    checks.append((name, bool(ok), detail))
    if not ok:
        print(f"FAIL {name} {detail}")

for origin, dist, npages in [("routmail.eu", ROOT/"dist/routmail-eu", 9),
                             ("docs.rout.be", ROOT/"dist/docs-rout-be", 4)]:
    htmls = sorted(p for p in dist.rglob("*.html"))
    mds = sorted(p for p in dist.rglob("*.md"))
    check(f"{origin} html count", len(htmls) == npages*4, f"{len(htmls)} != {npages*4}")
    check(f"{origin} md twins", len(mds) == npages*4, f"{len(mds)}")
    titles = set()
    for p in htmls:
        t = p.read_text()
        rel = p.relative_to(dist).as_posix()
        m = re.search(r'<script type="application/ld\+json">(.*?)</script>', t, re.S)
        ok = False; detail = "no jsonld"
        if m:
            try:
                g = json.loads(m.group(1))["@graph"]
                orgs = [n for n in g if n.get("@type") == "Organization"]
                ok = len(orgs) == 1 and orgs[0].get("@id") == ORG
                detail = str([o.get("@id") for o in orgs])
                ok = ok and all(n.get("publisher", {}).get("@id", ORG) == ORG for n in g)
            except Exception as e:
                detail = str(e)
        check(f"{origin}/{rel} jsonld @id", ok, detail)
        check(f"{origin}/{rel} canonical", f'<link rel="canonical" href="https://{origin}/' in t)
        for l in ["en", "nl", "fr", "de", "x-default"]:
            check(f"{origin}/{rel} hreflang {l}", f'hreflang="{l}"' in t)
        check(f"{origin}/{rel} md alternate", 'type="text/markdown"' in t)
        check(f"{origin}/{rel} no external src/href", not re.search(r'(?:src|href)="https?://(?!rout\.be|routmail\.eu|docs\.rout\.be|routpost\.eu)', t))
        check(f"{origin}/{rel} no data uri", '"data:' not in t and "url(data:" not in t)
        check(f"{origin}/{rel} toggle", "data-theme-toggle" in t and 'class="track"' in t)
        check(f"{origin}/{rel} viewport", 'name="viewport"' in t)
        tm = re.search(r"<title>(.*?)</title>", t)
        if tm: titles.add(tm.group(1))
        # SRI on css/js
        for sm in re.finditer(r'(?:href|src)="([^"]+\.(?:css|js))" integrity="(sha384-[^"]+)"', t):
            import base64
            target = (p.parent / sm.group(1)).resolve()
            data = target.read_bytes()
            want = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()
            check(f"{origin}/{rel} sri {sm.group(1)}", want == sm.group(2))
    check(f"{origin} unique titles >= pages", len(titles) >= npages, str(len(titles)))
    # sitemap
    sm = (dist/"sitemap.xml").read_text()
    root = ET.fromstring(sm)
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9", "x": "http://www.w3.org/1999/xhtml"}
    urls = root.findall("s:url", ns)
    expect = (npages - (2 if origin == "routmail.eu" else 0)) * 4
    check(f"{origin} sitemap urls", len(urls) == expect, f"{len(urls)} != {expect}")
    for u in urls:
        links = u.findall("x:link", ns)
        check(f"{origin} sitemap xhtml {u.findtext('s:loc', namespaces=ns)}",
              len(links) == 5 and u.findtext("s:lastmod", namespaces=ns) is not None)
    robots = (dist/"robots.txt").read_text()
    check(f"{origin} robots sitemap", f"Sitemap: https://{origin}/sitemap.xml" in robots)
    check(f"{origin} robots ai crawlers", "ClaudeBot" in robots and "GPTBot" in robots)
    llms = (dist/"llms.txt").read_text()
    for needle in ["app.routmail.eu", "routpost.eu", "docs.rout.be", ORG, "Pre-launch", "Do not invent"]:
        check(f"{origin} llms disambiguation {needle}", needle in llms)
    sec = (dist/".well-known/security.txt").read_text()
    for needle in ["Contact: mailto:hallo@rout.be", "Expires: 2027-06-30", f"Canonical: https://{origin}/.well-known/security.txt", "Preferred-Languages: en, nl, fr, de"]:
        check(f"{origin} security.txt {needle[:30]}", needle in sec)
    # manifest
    man = (dist/"MANIFEST.sha256").read_text().strip().splitlines()
    bad = []
    for line in man:
        h, rel = line.split("  ", 1)
        if hashlib.sha256((dist/rel).read_bytes()).hexdigest() != h:
            bad.append(rel)
    check(f"{origin} manifest {len(man)} entries", not bad, str(bad[:3]))
    prov = json.loads((dist/"provenance.json").read_text())
    check(f"{origin} provenance org", prov["org_id"] == ORG)
    check(f"{origin} wasm imports 0", prov["wasm"]["imports"] == 0 and prov["wasm"]["bytes"] > 50_000)

# compare matrix in 4 languages with 10 rows
for lang, rel in [("en","compare.html"),("nl","nl/compare.html"),("fr","fr/compare.html"),("de","de/compare.html")]:
    t = (ROOT/"dist/routmail-eu"/rel).read_text()
    rows = t.count("<tr>") - 1
    check(f"compare {lang} rows", rows == 10, str(rows))
    check(f"compare {lang} honest prelaunch", "pre-launch" in t.lower() or "pré-lancement" in t.lower())
# inspector lazy: wasm referenced only as data attr, no preload, JS fetches on click
insp = (ROOT/"dist/routmail-eu/inspector.html").read_text()
check("inspector data-wasm", "data-wasm=" in insp and ".wasm" in insp)
check('inspector no wasm preload', '.wasm" as=' not in insp and 'preload" href="assets/pq' not in insp)
js = next((ROOT/"dist/routmail-eu/assets").glob("inspector.*.js")).read_text()
check("inspector js lazy fetch on click", "addEventListener" in js and "fetch(url" in js and "getRandomValues" in js)
check("inspector buttons disabled pre-keygen", insp.count("disabled") >= 3)
# CSS CLS preconditions
css = next((ROOT/"dist/routmail-eu/assets").glob("site.*.css")).read_text()
for needle in ["font-display:optional", "scrollbar-gutter:stable", "min-height:132px", "max-height:132px", "min-height:64px"]:
    check(f"css cls {needle}", needle in css)
# no private-name attribution anywhere in dist text
hits = []
for p in (ROOT/"dist").rglob("*"):
    if p.is_file() and p.suffix in (".html", ".md", ".txt", ".json", ".xml"):
        if "Jona" in p.read_text(errors="ignore"):
            hits.append(str(p))
check("attribution ROUT/Delplanche only (no private name)", not hits, str(hits[:3]))

# discovery integration (Draft #382): icon matrix, per-page OG, chrome.css,
# brand-facts, oEmbed, Caddy md-negotiation
for origin, dist in [("routmail.eu", ROOT/"dist/routmail-eu"), ("docs.rout.be", ROOT/"dist/docs-rout-be")]:
    for rel in ["assets/icon.svg","assets/icon-monochrome.svg","assets/favicon.ico",
                "assets/apple-touch-icon.png","assets/icon-any-512.png",
                "assets/icon-maskable-512.png","assets/icon-monochrome-512.png",
                "assets/google-favicon-192.png","assets/bimi.svg",
                ".well-known/brand-facts.json"]:
        check(f"{origin} discovery {rel}", (dist/rel).exists())
    facts = json.loads((dist/".well-known/brand-facts.json").read_text())
    check(f"{origin} brand-facts org", facts["@id"] == ORG and facts["tracking"] == "none")
    man = json.loads((dist/"manifest.webmanifest").read_text())
    purposes = {i["purpose"] for i in man["icons"]}
    check(f"{origin} manifest purposes any/maskable/monochrome",
          {"any","maskable","monochrome"} <= purposes, str(purposes))
    prev = list((dist/"assets/preview").glob("*-og-*.png"))
    check(f"{origin} og previews present", len(prev) >= 16, str(len(prev)))
    home = (dist/"index.html").read_text()
    for needle in ["assets/preview/en-index-og-", "assets/icon.svg", "chrome.",
                   "fediverse:creator", "max-image-preview:large", "application/json+oembed"]:
        check(f"{origin} head {needle}", needle in home)
caddy = (ROOT/"Caddyfile.fragment").read_text()
for needle in ["text/markdown", "Vary Accept", "Cross-Origin-Resource-Policy cross-origin"]:
    check(f"caddy md-negotiation {needle}", needle in caddy)

# i18n gate: no English prose on nl/fr/de pages (duplicate-of-EN + stopwords)
r = subprocess.run([sys.executable, str(ROOT/"tools/check_i18n.py"),
                    str(ROOT/"dist/routmail-eu"), str(ROOT/"dist/docs-rout-be")],
                   capture_output=True, text=True)
print(r.stdout.strip())
check("i18n: 0 English blocks on nl/fr/de (routmail + docs)", r.returncode == 0,
      r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[:200])

passed = sum(1 for _, ok, _ in checks if ok)
print(f"validate: {passed}/{len(checks)} PASS")
sys.exit(0 if passed == len(checks) else 1)
