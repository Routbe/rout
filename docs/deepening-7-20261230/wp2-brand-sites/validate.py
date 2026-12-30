#!/usr/bin/env python3
"""WP2 validator: BIMI Tiny PS (RFC 9495), archive-paper tokens, sites.
Fail-closed; includes negative mutations that must be rejected."""
import json, re, sys
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
results = []
def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  {detail}" if detail else ""))

NS = "{http://www.w3.org/2000/svg}"
def bimi_ok(raw):
    if len(raw.encode()) > 32768:
        return False, "over 32KB"
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as e:
        return False, str(e)
    vb = root.get("viewBox", "").split()
    if not (root.get("version") == "1.2" and root.get("baseProfile") == "tiny-ps"
            and len(vb) == 4 and vb[2] == vb[3]):
        return False, "version/baseProfile/viewBox"
    title = root.find(NS + "title")
    if title is None or not (title.text or "").strip():
        return False, "title"
    tags = {el.tag.replace(NS, "") for el in root.iter()}
    if not tags <= {"svg", "title", "rect", "path"}:
        return False, f"tags {tags}"
    rects = root.findall(NS + "rect")
    if not any(r.get("width") == vb[2] and r.get("height") == vb[3]
               and (r.get("fill") or "").startswith("#") for r in rects):
        return False, "solid background"
    scrubbed = raw.replace('xmlns="http://www.w3.org/2000/svg"', "")
    banned = ["<script", "gradient", "<image", "<use", "<text", "animate",
              "href", "http://", "https://", "url(", "currentColor", "placeholder"]
    hit = [b for b in banned if b in scrubbed]
    if hit:
        return False, f"banned {hit}"
    if not root.findall(NS + "path"):
        return False, "no path geometry"
    return True, f"{len(raw.encode())}B"

for name in ("rout.svg", "rout-mail.svg", "rout-post.svg"):
    ok, detail = bimi_ok((HERE / "brand" / name).read_text())
    check(f"bimi.{name}", ok, detail)
base = (HERE / "brand/rout.svg").read_text()
for label, mutated in [
    ("script", base.replace("</svg>", "<script>alert(1)</script></svg>")),
    ("external", base.replace('fill="#121314"', 'fill="url(https://example.invalid/x)"', 1)),
    ("no-title", re.sub(r"<title>.*?</title>", "", base)),
    ("wrong-profile", base.replace('baseProfile="tiny-ps"', 'baseProfile="full"')),
    ("text", base.replace("</svg>", "<text>ROUT</text></svg>")),
]:
    ok, _ = bimi_ok(mutated)
    check(f"bimi.negative.{label}-rejected", not ok)

# tokens / archive paper
tokens = json.loads((Path.home() / "workspace/rout-48h-20261229/wp2-spec-web/spec/tokens/design-tokens.json").read_text())
a, o = tokens["color"]["archive"], tokens["color"]["obsidian"]
check("tokens.palette", (a["paper"]["value"], a["ink"]["value"], a["mail"]["value"],
      a["post"]["value"], o["ground"]["value"]) == ("#F5F2EB", "#121314", "#B3261E", "#1B365D", "#0B0C0D"))
check("tokens.radius-0", tokens["geometry"]["radius"]["value"] == "0")

def lum(h):
    rgb = [int(h[i:i+2], 16) / 255 for i in (1, 3, 5)]
    rgb = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]
worst = min((max(lum(p["fg"]), lum(p["bg"])) + 0.05) / (min(lum(p["fg"]), lum(p["bg"])) + 0.05)
            for p in tokens["contrastPairs"])
check("tokens.contrast>=4.5", worst >= 4.5, f"worst {worst:.2f}:1 over {len(tokens['contrastPairs'])} pairs")

sites = HERE / "sites"
pages = sorted(sites.rglob("*.html"))
check("sites.page-count", len(pages) == 56, f"{len(pages)} html (54 bundle + 2 inspector)")
radius_bad, logo_missing, ext_bad, js_pages = [], [], [], []
for p in pages:
    h = p.read_text()
    if any(v.strip() not in ("0", "0px") for v in re.findall(r"border-radius:\s*([^;}]+)", h)):
        radius_bad.append(str(p))
    if "rout-logo.svg" not in h:
        logo_missing.append(str(p.relative_to(sites)))
    for url in re.findall(r'(?:src|href)="(https?://[^"]+)"', h):
        if not re.search(r"(routmail\.eu|routpost\.eu|docs\.rout\.be|rout\.be)/", url):
            ext_bad.append((str(p.relative_to(sites)), url))
    if re.search(r"<script>(?!\s*\{)", h) or "<script>" in h and "application/ld+json" not in h.split("<script>")[0][-60:]:
        if '"use strict"' in h:
            js_pages.append(str(p.relative_to(sites)))
check("sites.radius-0-everywhere", not radius_bad, str(radius_bad[:3]))
check("sites.real-logo-every-page", not logo_missing, str(logo_missing[:3]))
check("sites.0-external-requests", not ext_bad, str(ext_bad[:3]))
check("sites.js-only-inspector+ledger", sorted(js_pages) == [
    "routmail-eu/en/inspector.html", "routmail-eu/en/ledger.html",
    "routpost-eu/en/breaker.html", "routpost-eu/en/inspector.html"], str(sorted(js_pages)))
for site in ("routmail-eu", "routpost-eu"):
    h = (sites / site / "en/inspector.html").read_text()
    check(f"inspector.{site}.5-scenarios",
          h.count("data-scenario=") >= 5 and "Live Packet" in h and "ZK inspector" in h
          and "Server view" in h and "aria-live" in h and "prefers-reduced-motion" in h)
    check(f"inspector.{site}.csp", "Content-Security-Policy" in h and "default-src 'none'" in h)
for site, page in (("routmail-eu", "en/ledger.html"), ("routpost-eu", "en/breaker.html")):
    h = (sites / site / page).read_text()
    check(f"ledger-toggle.{site}", 'id="ledger-toggle"' in h and "aria-expanded" in h and "<noscript>" in h)
check("brand.no-placeholder", "placeholder" not in
      "".join((HERE / "brand" / n).read_text() for n in ("rout.svg", "rout-mail.svg", "rout-post.svg")))
print(f"\n{sum(results)}/{len(results)} PASS")
sys.exit(0 if all(results) else 1)
