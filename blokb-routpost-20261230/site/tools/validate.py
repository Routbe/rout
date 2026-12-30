#!/usr/bin/env python3
"""Validator for routpost.eu dist. ROUT / Delplanche. Exit 1 on any FAIL."""
import base64, hashlib, json, pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
D = ROOT / "dist" / "routpost-eu"
checks = []
def chk(name, ok, detail=""): checks.append((name, bool(ok), detail))
def read(p): return (D / p).read_text(encoding="utf-8", errors="replace")
PAGES = ("index", "architecture", "security", "legal", "privacy", "inspector", "404", "50x")
pages = [f"{p}{n}.html" for p in ("", "nl/", "fr/", "de/") for n in PAGES]
chk("32 pages exist (4 lang x 8)", all((D / p).exists() for p in pages), str(len(pages)))
html = {p: read(p) for p in pages}
chk("hreflang en/nl/fr/de/x-default on all pages",
    all(all(f'hreflang="{l}"' in h for l in ("en", "nl", "fr", "de", "x-default")) for h in html.values()))
chk("canonical routpost.eu on all pages",
    all('rel="canonical" href="https://routpost.eu/' in h for h in html.values()))
chk("OG image meta on all pages", all("og-1200x630.png" in h for h in html.values()))
chk("JSON-LD @id rout.be/#org publisher", all("https://rout.be/#org" in h for h in html.values()))
chk("no data: URIs", not any(re.search(r'(?:src|href)="data:|url\(data:', h) for h in html.values()))
ext = [m for h in html.values() for m in re.findall(r'(?:src|href)="(https?://[^"]+)"', h)
       if not m.startswith(("https://routpost.eu", "https://rout.be/"))]
chk("no external requests (only routpost.eu/rout.be links)", not ext, str(ext))
js_pages = [p for p, h in html.items() if "<script src=" in h]
chk("JS only on 4 inspector pages",
    sorted(js_pages) == sorted([f"{p}inspector.html" for p in ("", "nl/", "fr/", "de/")]), str(js_pages))
chk("honest JS copy (no '0 JavaScript' claim), 0 cookies stated",
    all("0 JavaScript" not in h and "0 cookies" in h.lower() for h in html.values()))
chk("SRI on css (+js on inspector)",
    all('integrity="sha384-' in h for h in html.values())
    and all(html[p + "inspector.html"].count('integrity="sha384-') == 2
            for p in ("", "nl/", "fr/", "de/")))
chk("nav architecture+security+inspector on all pages",
    all(all(x in h for x in ("architecture.html", "security.html", "inspector.html"))
        for h in html.values()))
chk("wordmark rout/post/.eu spans on all pages",
    all('class="wordmark">rout<span class="post">post</span><span class="eu">.eu</span>' in h
        for h in html.values()))
chk("rabbit logo img on all pages", all("assets/rout-logo.svg" in h for h in html.values()))
chk("attribution ROUT / Delplanche on all pages", all("ROUT / Delplanche" in h for h in html.values()))
chk("pre-launch honesty on all pages",
    all(any(x in h.lower() for x in ("pre-launch","pré-lancement")) for h in html.values()))
for p in ("", "nl/", "fr/", "de/"):
    a, s = html[p + "architecture.html"], html[p + "security.html"]
    chk(f"{p or 'en/'}architecture consent/cid/roles/breaker",
        all(k in a for k in ("cid:", "app.routpost.eu", "rout.be", "01//", "05//", "0,08" if p else "0.08",
                             "RFC 8058", "Null MX")))
    chk(f"{p or 'en/'}security policy/native-lock/RFC matrix",
        all(k in s for k in ("ROUT-POLICY-V2", "Native-Only Lock", "RFC 8058", "RFC 7489",
                             "RFC 7505", "BIMI", "01//", "05//")))
    h = html[p + "index.html"]
    chk(f"{p or 'en/'}home hero cards+stamp",
        all(k in h for k in ("cid:cover@routpost.eu", "ROUT·EU", "CONSENT", "SIGNED",
                             "card tier1", "card tier2", "<em>")))
    ins = html[p + "inspector.html"]
    chk(f"{p or 'en/'}inspector 3 scenarios + masks 35/128/93 (JS-off readable)",
        ins.count('data-scenario="') == 3
        and all(f"mask {m}:" in ins for m in (35, 128, 93))
        and "cid:routpost-1@routpost.eu" in ins)
css = read("assets/site.css")
for name, needle in [("zero-JS dark toggle :has", "#theme-toggle:checked"),
                     ("print CSS", "@media print"), ("forced-colors", "forced-colors"),
                     ("reduced-motion", "prefers-reduced-motion"),
                     ("prussian light #1B365D", "#1B365D"), ("prussian dark #8FB0E8", "#8FB0E8"),
                     ("paper #F2EFE9", "#F2EFE9"), ("obsidian #0B0C0D", "#0B0C0D"),
                     ("ink #121314", "#121314"), ("stone #5E5B54", "#5E5B54"),
                     ("grid light #D8D3C8", "#D8D3C8"), ("grid dark #23262A", "#23262A"),
                     ("0px radius", "border-radius:0"),
                     ("no non-zero radius", not re.search(r"border-radius:(?!0[;}\s])", css)),
                     ("serif tracking -0.025em", "letter-spacing:-0.025em"),
                     ("serif lh 1.06", "line-height:1.06"), ("italic accent em", "h1 em"),
                     ("mono tnum/zero", "slashed-zero"), ("@font-face WOFF2", "format('woff2')")]:
    chk(name, needle in css if isinstance(needle, str) else needle)
fonts = sorted((D / "assets/fonts").glob("*.woff2"))
chk("7 self-hosted WOFF2 fonts",
    len(fonts) == 7 and all(f.read_bytes()[:4] == b"wOF2" for f in fonts),
    ", ".join(f"{f.name}:{f.stat().st_size}" for f in fonts))
chk("font LICENSE present", (D / "assets/fonts/LICENSE.txt").exists())
tokens = json.loads(read("assets/design-tokens.json"))
chk("tokens prussian light/dark",
    tokens["routpost"]["prussianLight"] == "#1B365D"
    and tokens["routpost"]["prussianDark"] == "#8FB0E8"
    and tokens["color"]["obsidian"]["post"]["value"] == "#8FB0E8")
def lum(hx):
    c = [int(hx[i:i+2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]
r_light = (lum("#F2EFE9") + .05) / (lum("#1B365D") + .05)
r_dark = (lum("#8FB0E8") + .05) / (lum("#0B0C0D") + .05)
chk("contrast prussian on paper >= 7:1", r_light >= 7, f"{r_light:.2f}:1")
chk("contrast prussian-dark on obsidian >= 7:1", r_dark >= 7, f"{r_dark:.2f}:1")
# wasm: real module, 0 imports, SRI matches js + sri.json + inspector pages
wasm = (D / "assets/inspector.wasm").read_bytes()
chk("wasm magic + size", wasm[:4] == b"\x00asm" and len(wasm) > 1000, f"{len(wasm)}B")
def sri(b): return "sha384-" + base64.b64encode(hashlib.sha384(b).digest()).decode()
chk("wasm SRI in inspector.js (fail-closed check)",
    sri(wasm) in read("assets/inspector.js") and "integrity mismatch" in read("assets/inspector.js"))
chk("wasm sha256 printed on inspector pages",
    all(hashlib.sha256(wasm).hexdigest() in html[p + "inspector.html"]
        for p in ("", "nl/", "fr/", "de/")))
srij = json.loads(read("sri.json"))
chk("sri.json css/js/wasm match",
    srij["assets/site.css"] == sri((D / "assets/site.css").read_bytes())
    and srij["assets/inspector.js"] == sri((D / "assets/inspector.js").read_bytes())
    and srij["assets/inspector.wasm"] == sri(wasm))
prov = json.loads(read("provenance.json"))
chk("provenance scenario masks 35/128/93",
    [v["mask"] for v in prov["scenario_verdicts_computed_by_wasm_under_node"]] == [35, 128, 93])
chk("provenance reused rabbit/BIMI/fonts hashed",
    "assets/rout-logo.svg" in prov["reused_from_routmail_dist_sha256"]
    and any("bimi" in k for k in prov["reused_from_routmail_dist_sha256"]))
bimi = read("assets/bimi.svg")
chk("BIMI tiny-ps, retitled ROUT Post, rabbit path",
    'baseProfile="tiny-ps"' in bimi and "<title>ROUT Post</title>" in bimi and "<path" in bimi)
st = read(".well-known/security.txt")
chk("security.txt hallo@rout.be + policy + expiry",
    "Contact: mailto:hallo@rout.be" in st and "Policy: https://routpost.eu/security.html" in st
    and "Expires: 2027-06-30" in st and "Canonical: https://routpost.eu/.well-known/security.txt" in st)
chk("legal pages state Null MX defensive + hallo@rout.be",
    all("Null MX" in html[p + "legal.html"] and "hallo@rout.be" in html[p + "legal.html"]
        for p in ("", "nl/", "fr/", "de/")))
status = json.loads(read("security-status.json"))
chk("security-status pre-launch/unsigned/not deployed",
    status["status"] == "pre-launch" and status["deployed"] is False
    and status["artifact_signing"] == "pre-fase0-unsigned")
sm = read("sitemap.xml")
chk("sitemap 24 canonical URLs", sm.count("<loc>") == 24, str(sm.count("<loc>")))
chk("robots + llms present", "Sitemap: https://routpost.eu/sitemap.xml" in read("robots.txt")
    and "ROUT // POST" in read("llms.txt") and "hallo@rout.be" in read("llms.txt"))
man = read("MANIFEST.sha256").strip().splitlines()
bad = []
for line in man:
    digest, path = line.split("  ", 1)
    f = D / path
    if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest() != digest:
        bad.append(path)
chk("MANIFEST.sha256 all entries verify", not bad, f"{len(man)} entries, bad={bad}")
ondisk = {str(p.relative_to(D)) for p in D.rglob("*") if p.is_file()}
chk("manifest covers every file except itself",
    ondisk - {"MANIFEST.sha256"} == {l.split("  ", 1)[1] for l in man},
    f"{len(ondisk)} files")
chk("precompressed .br/.gz for html/css/js",
    all((D / (p + ext)).exists() for p in ("index.html", "assets/site.css", "assets/inspector.js")
        for ext in (".br", ".gz")))
og = (D / "assets/og-1200x630.png").read_bytes()
chk("OG png 1200x630", og[:8] == b"\x89PNG\r\n\x1a\n"
    and int.from_bytes(og[16:20], "big") == 1200 and int.from_bytes(og[20:24], "big") == 630)
chk("manifest.webmanifest prussian theme",
    json.loads(read("manifest.webmanifest"))["theme_color"] == "#1B365D")
chk("verify-live.sh present, mentions Null MX",
    "Null MX" in read("verify-live.sh"))
fails = [c for c in checks if not c[1]]
for name, ok, detail in checks:
    print(("PASS " if ok else "FAIL ") + name + (f" [{detail}]" if detail else ""))
print(f"\n{len(checks) - len(fails)}/{len(checks)} PASS")
sys.exit(1 if fails else 0)
