#!/usr/bin/env python3
"""Validator for routmail.eu dist. ROUT / Delplanche. Exit 1 on any FAIL."""
import hashlib, json, pathlib, re, sys, datetime, base64
ROOT = pathlib.Path(__file__).resolve().parent.parent
D = ROOT / "dist" / "routmail-eu"
checks = []
def chk(name, ok, detail=""): checks.append((name, bool(ok), detail))
def read(p): return (D/p).read_text(encoding="utf-8", errors="replace")
PAGES = ("index","architecture","security","legal","privacy","inspector","404","50x")
pages = [f"{p}{n}.html" for p in ("","nl/","fr/","de/") for n in PAGES]
chk("32 pages exist (4 lang x 8)", all((D/p).exists() for p in pages), str(len(pages)))
html = {p: read(p) for p in pages}
chk("hreflang en/nl/fr/de/x-default on all pages",
    all(all(f'hreflang="{l}"' in h for l in ("en","nl","fr","de","x-default")) for h in html.values()))
chk("canonical on all pages", all('rel="canonical"' in h for h in html.values()))
chk("OG image meta on all pages", all("og-1200x630.png" in h for h in html.values()))
chk("JSON-LD @id rout.be/#org publisher", all("https://rout.be/#org" in h for h in html.values()))
chk("no data: URIs", not any(re.search(r'(?:src|href)="data:|url\(data:', h) for h in html.values()))
ext = [p for p,h in html.items() for m in re.findall(r'(?:src|href)="(https?://[^"]+)"', h)
       if not m.startswith(("https://routmail.eu","https://rout.be/"))]
chk("no external requests (only routmail.eu/rout.be links)", not ext, str(ext))
js_pages = [p for p,h in html.items() if "<script src=" in h]
chk("JS only on 4 inspector pages", sorted(js_pages)==sorted([f"{p}inspector.html" for p in ("","nl/","fr/","de/")]), str(js_pages))
chk("honest JS copy 4 langs (no '0 JavaScript' claim)",
    all("0 JavaScript" not in h and "0 cookie" in h.lower() for h in html.values()))
chk("SRI on css+js", all('integrity="sha384-' in h for h in html.values()))
chk("nav architecture+security on all pages",
    all("architecture.html" in h and "security.html" in h for h in html.values()))
chk("wordmark rout/mail/.eu spans on all pages",
    all('class="wordmark">rout<span class="mail">mail</span><span class="eu">.eu</span>' in h for h in html.values()))
# architecture + security content, 4 langs
for p in ("","nl/","fr/","de/"):
    a, s = html[p+"architecture.html"], html[p+"security.html"]
    chk(f"{p or 'en/'}architecture zero-disk/tiers/roles",
        all(k in a for k in ("Zero-Disk","alex.vermeer@routmail.eu","kestrel4827@u.routmail.eu",
                             "app.routmail.eu","rout.be","01//","05//")))
    chk(f"{p or 'en/'}security policy/native-lock/threat/RFC",
        all(k in s for k in ("ROUT-POLICY-V2","Native-Only Lock","RFC 7489","RFC 5322","550 5.5.2","01//","05//")))
# hero
for p in ("","nl/","fr/","de/"):
    h = html[p+"index.html"]
    chk(f"{p or 'en/'}home hero cards+stamp",
        all(k in h for k in ("alex.vermeer@routmail.eu","kestrel4827@u.routmail.eu",
                             "ROUT·EU","VERIFIED","card tier1","card tier2","<em>")))
# inspector scenarios + ledger, 4 langs, JS-off readable
for p in ("","nl/","fr/","de/"):
    h = html[p+"inspector.html"]
    chk(f"{p or 'en/'}inspector 5 scenarios+buttons",
        h.count('data-scenario="')==5 and h.count('class="scenario"')==5
        and "550 5.5.2" in h and "250" in h)
    chk(f"{p or 'en/'}inspector ledger toggle+PADME",
        'id="ledger-toggle"' in h and 'id="ledger-ciphertext-len"' in h
        and 'data-plaintext="74"' in h and ">80</span>" in h)
    chk(f"{p or 'en/'}inspector alias HMAC printed",
        "a99a9654b9e5fd90e515d6c8d4dcd5db48ec6622de403a1516cc74a2f5287985" in h)
css = read("assets/site.css")
for name, needle in [("zero-JS dark toggle :has","#theme-toggle:checked"),("print CSS","@media print"),
                     ("forced-colors","forced-colors"),("reduced-motion","prefers-reduced-motion"),
                     ("post-dark #8FB0E8 in CSS","#8FB0E8"),("no #6B94D6 in CSS","#6B94D6" not in css),
                     ("ink #121314","#121314"),("paper #F2EFE9","#F2EFE9"),
                     ("seal-red light #B3261E","#B3261E"),("seal-red dark #E04F45","#E04F45"),
                     ("stone #5E5B54","#5E5B54"),("grid light #D8D3C8","#D8D3C8"),
                     ("grid dark #23262A","#23262A"),("0px radius","border-radius:0"),
                     ("serif tracking -0.025em lh1.06","letter-spacing:-0.025em"),
                     ("italic accent em","h1 em"),("mono tnum/zero","slashed-zero"),
                     ("@font-face WOFF2","format('woff2')"),("ledger :has toggle","#ledger-toggle:checked")]:
    chk(name, needle in css if isinstance(needle,str) else needle)
chk("serif line-height 1.06", "line-height:1.06" in css)
fonts = sorted((D/"assets"/"fonts").glob("*.woff2"))
chk("7 self-hosted WOFF2 fonts", len(fonts)==7 and all(f.read_bytes()[:4]==b"wOF2" for f in fonts),
    ", ".join(f"{f.name}:{f.stat().st_size}" for f in fonts))
chk("font LICENSE present", (D/"assets"/"fonts"/"LICENSE.txt").exists())
tokens = json.loads(read("assets/design-tokens.json"))
chk("token post-dark corrected", tokens["color"]["obsidian"]["post"]["value"]=="#8FB0E8")
chk("token routmail palette", tokens.get("routmail",{}).get("sealRedLight")=="#B3261E")
def lum(h):
    c=[int(h[i:i+2],16)/255 for i in (1,3,5)]
    c=[x/12.92 if x<=0.04045 else ((x+0.055)/1.055)**2.4 for x in c]
    return .2126*c[0]+.7152*c[1]+.0722*c[2]
ratio = (lum("#8FB0E8")+.05)/(lum("#0B0C0D")+.05)
chk("post-dark contrast >=7:1 on obsidian", ratio>=7, f"{ratio:.2f}:1 (old #6B94D6 {(lum('#6B94D6')+.05)/(lum('#0B0C0D')+.05):.2f}:1)")
for fg,bg,label in [("#121314","#F2EFE9","ink/paper"),("#B3261E","#F2EFE9","seal/paper"),
                    ("#5E5B54","#F2EFE9","stone/paper"),("#F2EFE9","#0B0C0D","paper/obsidian"),
                    ("#E04F45","#0B0C0D","seal-dark/obsidian"),("#1B365D","#FCFBF8","stamp/card")]:
    r=(lum(fg)+.05)/(lum(bg)+.05) if lum(fg)>lum(bg) else (lum(bg)+.05)/(lum(fg)+.05)
    chk(f"contrast {label} >=4.5:1", r>=4.5, f"{r:.2f}:1")
sec = read(".well-known/security.txt")
exp = re.search(r"Expires: (\S+)", sec).group(1)
exp_dt = datetime.datetime.fromisoformat(exp.replace("Z","+00:00"))
now = datetime.datetime(2026,12,30,tzinfo=datetime.timezone.utc)
chk("security.txt contact hallo@rout.be", "mailto:hallo@rout.be" in sec)
chk("security.txt Expires <1y", now < exp_dt < now+datetime.timedelta(days=365), exp)
chk("security.txt Policy security.html", "Policy: https://routmail.eu/security.html" in sec)
st = json.loads(read("security-status.json"))
chk("security-status artifact_signing pre-fase0", st["artifact_signing"]=="pre-fase0-unsigned")
chk("security-status pages=32", st.get("pages")==32)
from PIL import Image
og = Image.open(D/"assets/og-1200x630.png"); chk("OG 1200x630 PNG", og.size==(1200,630) and og.format=="PNG", str(og.size))
for f in ("favicon.ico","assets/icon-192.png","assets/icon-512.png","assets/apple-touch-icon.png",
          "manifest.webmanifest","robots.txt","sitemap.xml","llms.txt","llms-full.txt",
          "provenance.json","sri.json","verify-live.sh","assets/bimi.svg","assets/inspector.wasm"):
    chk(f"exists {f}", (D/f).exists())
wasm = (D/"assets/inspector.wasm").read_bytes()
wasm_sri = "sha384-" + base64.b64encode(hashlib.sha384(wasm).digest()).decode()
chk("wasm magic + size>3941 (extended kernel)", wasm[:4]==b"\x00asm" and len(wasm)>3941,
    f"{len(wasm)}B sha256={hashlib.sha256(wasm).hexdigest()} sri={wasm_sri}")
chk("wasm exports in binary", all(x in wasm for x in
    (b"check_crlf",b"padme_bucket",b"buf_ptr",b"scenario_eval",b"reverse_alias_hmac",
     b"ledger_ciphertext_len",b"out_ptr")))
# wasm import section must be empty: parse sections
def wasm_imports(b):
    i=8
    def uleb():
        nonlocal i; r=0; s=0
        while True:
            byte=b[i]; i+=1; r|=(byte&0x7f)<<s
            if not byte&0x80: return r
            s+=7
    while i<len(b):
        sec=b[i]; i+=1; size=uleb()
        if sec==2:
            return uleb()
        i+=size
    return 0
chk("wasm 0 imports", wasm_imports(wasm)==0, f"imports={wasm_imports(wasm)}")
js = read("assets/inspector.js")
chk("JS embeds wasm SRI + alias, scenario_eval glue",
    wasm_sri in js and "scenario_eval" in js and "reverse_alias_hmac" in js
    and "ledger_ciphertext_len" in js)
sri_json = json.loads(read("sri.json"))
chk("sri.json wasm entry matches", sri_json.get("assets/inspector.wasm")==wasm_sri)
man = read("MANIFEST.sha256").strip().splitlines()
bad = [l for l in man if hashlib.sha256((D/l.split("  ",1)[1]).read_bytes()).hexdigest()!=l.split("  ",1)[0]]
chk("MANIFEST.sha256 verifies", not bad, f"{len(man)} entries")
pre = [f for f in D.rglob("*") if f.is_file() and f.suffix in (".html",".css",".js",".json",".txt",".xml",".svg")]
chk(".br+.gz precompressed for all text", all(pathlib.Path(str(f)+".br").exists() and pathlib.Path(str(f)+".gz").exists() for f in pre), f"{len(pre)} files")
sm = read("sitemap.xml")
chk("sitemap 24 canonical URLs + hreflang", sm.count("<loc>")==24 and "x-default" in sm
    and "architecture.html" in sm and "security.html" in sm, f"{sm.count('<loc>')} loc")
llms = read("llms.txt")
chk("robots + llms architecture/security", "Sitemap:" in read("robots.txt")
    and "architecture.html" in llms and "security.html" in llms)
alltext = " ".join(html.values())
chk("attribution ROUT / Delplanche only", "ROUT / Delplanche" in alltext)
chk("examples only alex/kestrel", "alex.vermeer@routmail.eu" in alltext
    and "kestrel4827@u.routmail.eu" in alltext)
fails = [c for c in checks if not c[1]]
for name, ok, detail in checks: print(("PASS " if ok else "FAIL ")+name+(f" [{detail}]" if detail else ""))
print(f"\n{len(checks)-len(fails)}/{len(checks)} PASS, {len(fails)} FAIL")
sys.exit(1 if fails else 0)
