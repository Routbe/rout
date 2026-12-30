#!/usr/bin/env python3
"""Fail-closed validator for WP2 (Python stdlib only).
Usage: validate.py [--root DIR]  (default: parent of tools/)
Exit 0 only if every check passes. Exceptions count as FAIL."""
import argparse, gzip, hashlib, json, re, sys, tarfile, io
import xml.etree.ElementTree as ET
from pathlib import Path

ap = argparse.ArgumentParser(); ap.add_argument("--root", default=None)
args = ap.parse_args()
ROOT = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
SPEC, SITES = ROOT / "spec", ROOT / "sites"
LANGS = ["en", "nl", "fr", "de"]
EXPECTED = {  # dir: (domain, pages per language)
  "routmail-eu": ("routmail.eu", 7), "routpost-eu": ("routpost.eu", 6),
  "docs-rout-be": ("docs.rout.be", 3), "rout-be": ("rout.be", 3)}
results = []
def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  {detail}" if detail else ""))
def guard(name, fn):
    try: fn()
    except Exception as e: check(name, False, f"exception: {e!r}")

def lum(hexv):
    rgb = [int(hexv[i:i+2], 16) / 255 for i in (1, 3, 5)]
    rgb = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]
def contrast(fg, bg):
    a, b = lum(fg), lum(bg)
    return (max(a, b) + 0.05) / (min(a, b) + 0.05)

# 1 tokens + contrast
def t_tokens():
    t = json.loads((SPEC / "tokens/design-tokens.json").read_text())
    a, o = t["color"]["archive"], t["color"]["obsidian"]
    exact = [(a["paper"]["value"], "#F5F2EB"), (a["paperRaised"]["value"], "#FCFBF8"),
             (a["ink"]["value"], "#121314"), (a["mail"]["value"], "#B3261E"),
             (a["post"]["value"], "#1B365D"), (a["muted"]["value"], "#5E5B54"),
             (o["ground"]["value"], "#0B0C0D"), (o["signal"]["value"], "#E04F45")]
    check("tokens.exact-palette", all(x == y for x, y in exact), str(exact))
    check("tokens.radius-0", t["geometry"]["radius"]["value"] == "0")
    check("tokens.grid-1px", t["geometry"]["grid"]["unit"] == "1px")
    ty = t["type"]
    check("tokens.type-stacks", all(ty[k]["stack"] for k in ("serif", "sans", "mono")))
    check("tokens.tnum-zero", "tabular-nums" in ty["numeric"]["fontVariantNumeric"]
          and "slashed-zero" in ty["numeric"]["fontVariantNumeric"]
          and '"tnum" 1' in ty["numeric"]["fontFeatureSettings"]
          and '"zero" 1' in ty["numeric"]["fontFeatureSettings"])
    worst = 99
    for p in t["contrastPairs"]:
        r = contrast(p["fg"], p["bg"]); worst = min(worst, r)
        if r < p["minRatio"]:
            check(f"contrast {p['use']}", False, f"{r:.2f} < {p['minRatio']}")
    check("tokens.contrast-pairs", worst >= 4.5,
          f"{len(t['contrastPairs'])} pairs, worst {worst:.2f}:1")
guard("tokens", t_tokens)

# 2 spec: 0 executable code
def t_noexec():
    bad = []
    for p in SPEC.rglob("*"):
        if not p.is_file(): continue
        if p.suffix in {".py", ".sh", ".js", ".ts", ".tsx", ".rb", ".pl", ".php"}: bad.append(str(p))
        if p.read_bytes()[:2] == b"#!": bad.append(str(p) + " (shebang)")
        if p.stat().st_mode & 0o111: bad.append(str(p) + " (exec bit)")
    check("spec.zero-executable-code", not bad, "; ".join(bad))
guard("spec.noexec", t_noexec)

# 3 BIMI
def t_bimi():
    for name in ["rout.svg", "rout-mail.svg", "rout-post.svg"]:
        raw = (SPEC / "brand" / name).read_text()
        root = ET.fromstring(raw)
        vb = root.get("viewBox", "").split()
        ok = (root.get("version") == "1.2" and root.get("baseProfile") == "tiny-ps"
              and len(vb) == 4 and vb[2] == vb[3])
        title = root.find("{http://www.w3.org/2000/svg}title")
        ok = ok and title is not None and bool((title.text or "").strip())
        rects = root.findall("{http://www.w3.org/2000/svg}rect")
        ok = ok and any(r.get("width") == "100" and r.get("height") == "100"
                        and r.get("fill", "").startswith("#") for r in rects)
        banned = ["<script", "gradient", "<image", "<use", "<a ", "animate",
                  "href", "http://", "https://", "url("]
        # xmlns namespace URI is the only allowed http string
        scrubbed = raw.replace('xmlns="http://www.w3.org/2000/svg"', "")
        ok = ok and not any(b in scrubbed for b in banned)
        check(f"bimi.{name}", ok)
    readme = (SPEC / "brand/README.md").read_text()
    check("bimi.placeholder-declared", "placeholder" in readme.lower()
          and "nothing was fetched or copied" in readme)
guard("bimi", t_bimi)

# 4 origins
def t_origins():
    o = json.loads((SPEC / "contracts/origins.json").read_text())
    by = {x["origin"]: x for x in o["origins"]}
    need = {"id.rout.be", "app.rout.be", "dev.rout.be", "docs.rout.be", "rout.be",
            "routmail.eu", "app.routmail.eu", "routpost.eu", "app.routpost.eu", "rout.dlp.li"}
    check("origins.matrix-complete", need <= set(by), f"{len(by)} origins")
    check("origins.no-god-mode", all(x["godMode"] is False for x in by.values()))
    statics = [x for x in by.values() if x["kind"] == "static"]
    check("origins.static-clean", all(x["cookies"] == "none" and x["javascript"] == "none"
          and x["externalRequests"] == 0 for x in statics), f"{len(statics)} static")
    check("origins.id-strict", "__Host-" in by["id.rout.be"]["cookies"]
          and "SameSite=Strict" in by["id.rout.be"]["cookies"]
          and "passkey" in by["id.rout.be"]["auth"].lower())
    for h in ["app.routmail.eu", "app.routpost.eu"]:
        check(f"origins.{h}-oidc-pkce-dpop",
              all(s in by[h]["auth"] for s in ("OIDC", "PKCE", "DPoP")))
    check("origins.admin-mtls-fido2", "mTLS" in by["rout.dlp.li"]["auth"]
          and "FIDO2" in by["rout.dlp.li"]["auth"]
          and "0 vault keys" in by["rout.dlp.li"]["notes"])
guard("origins", t_origins)

# 5 contracts
def t_contracts():
    for p in SPEC.rglob("*.json"):
        json.loads(p.read_text())
    check("contracts.all-json-valid", True,
          f"{len(list(SPEC.rglob('*.json')))} json files")
    schemas = list(SPEC.rglob("*.schema.json"))
    ok = True
    for p in schemas:
        s = json.loads(p.read_text())
        ok = ok and s.get("$schema", "").endswith("2020-12/schema") and s.get("$id")
        ok = ok and set(s.get("required", [])) <= set(s.get("properties", {}))
        ok = ok and s.get("additionalProperties") is False
    check("contracts.schemas-wellformed", ok, f"{len(schemas)} schemas")
    tiers = json.loads((SPEC / "contracts/mail/tiers.json").read_text())["tiers"]
    check("contracts.mail-tiers", len(tiers) == 4
          and all(t["handleTombstone"] is True for t in tiers))
    rfc = json.loads((SPEC / "contracts/mail/rfc.json").read_text())["entries"]
    check("contracts.mail-rfc-matrix", len(rfc) >= 12
          and all(e["status"] in {"implemented", "partial", "planned", "not-applicable"}
                  for e in rfc), f"{len(rfc)} RFC entries")
    pol = json.loads((SPEC / "contracts/mail/policy.json").read_text())
    check("contracts.mail-defensive-policy", all(
        d["nullMx"] and d["spf"]["allMechanism"] == "-all"
        and d["dmarc"]["policy"] == "reject" and d["dnssec"]
        for d in pol["defensivePhase1"]))
    post = json.loads((SPEC / "contracts/post/policy.json").read_text())
    check("contracts.post-breaker-0.08pct",
          post["breaker"]["complaintRateThreshold"] == 0.0008)
    oa = json.loads((SPEC / "contracts/dev/openapi.json").read_text())
    check("contracts.dev-openapi", oa["openapi"] == "3.1.0" and len(oa["paths"]) >= 5,
          f"{len(oa['paths'])} paths")
    wh = json.loads((SPEC / "contracts/dev/webhook-signing.json").read_text())
    check("contracts.dev-webhook-signing", wh["algorithm"] == "Ed25519"
          and "300" in " ".join(wh["rules"])
          and wh["testVector"]["status"] == "BLOCKED")
guard("contracts", t_contracts)

# 6 anti-slop / private name / forbidden strings in spec+sites
BANNED = ["lorem", "delve", "seamless", "revolutioni", "cutting-edge", "leverage",
          "unlock", "supercharge", "game-changer", "in today's", "elevate your",
          "synergy", "lovable", "@r.post", ".you", "jdelplanche", "de smet"]
def t_antislop():
    hits = []
    for base in (SPEC, SITES):
        for p in base.rglob("*"):
            if not p.is_file() or p.name == "MANIFEST.sha256": continue
            text = p.read_text(encoding="utf-8", errors="strict")
            low = text.lower()
            for b in BANNED:
                if b in low: hits.append(f"{p.relative_to(ROOT)}:{b}")
            if re.search(r"\bjona\b", low): hits.append(f"{p.relative_to(ROOT)}:private-name")
            if text.count("Delplanche") != text.count("ROUT / Delplanche"):
                hits.append(f"{p.relative_to(ROOT)}:attribution-context")
            if any(ord(c) >= 0x1F300 for c in text):
                hits.append(f"{p.relative_to(ROOT)}:emoji")
    check("antislop.private-name.forbidden", not hits, "; ".join(hits[:8]))
guard("antislop", t_antislop)

# 7 sites
def page_url(domain, lang, slug):
    return f"https://{domain}/{lang}/" if slug == "index" else f"https://{domain}/{lang}/{slug}.html"

def t_sites():
    total = 0; maxgz = 0
    for d, (domain, per_lang) in EXPECTED.items():
        base = SITES / d
        slugs = sorted(p.stem for p in (base / "en").glob("*.html"))
        check(f"sites.{d}.page-count", len(slugs) == per_lang,
              f"{len(slugs)} pages/lang x4 + root")
        for lang in LANGS:
            got = sorted(p.stem for p in (base / lang).glob("*.html"))
            if got != slugs:
                check(f"sites.{d}.{lang}.slug-parity", False, str(got))
        htmls = [base / "index.html"] + [base / l / f"{s}.html" for l in LANGS for s in slugs]
        for p in htmls:
            total += 1
            raw = p.read_bytes(); text = raw.decode("utf-8")
            gz = len(gzip.compress(raw, compresslevel=9)); maxgz = max(maxgz, gz)
            rel = p.relative_to(ROOT).as_posix()
            if gz >= 40 * 1024: check(f"size {rel}", False, f"{gz} gz bytes")
            # canonical + hreflang
            can = re.search(r'<link rel="canonical" href="([^"]+)">', text)
            if p.parent == base:
                want_can, slug = f"https://{domain}/", "index"
            else:
                slug = p.stem; want_can = page_url(domain, p.parent.name, slug)
            if not can or can.group(1) != want_can:
                check(f"canonical {rel}", False, can.group(1) if can else "missing")
            alts = dict(re.findall(r'<link rel="alternate" hreflang="([^"]+)" href="([^"]+)">', text))
            want_alts = {l: page_url(domain, l, slug) for l in LANGS}
            want_alts["x-default"] = page_url(domain, "en", slug)
            if alts != want_alts: check(f"hreflang {rel}", False, str(alts))
            # JSON-LD
            m = re.findall(r'<script type="application/ld\+json">(.*?)</script>', text, re.S)
            if len(m) != 1: check(f"jsonld-count {rel}", False, str(len(m)))
            else:
                ld = json.loads(m[0])
                if ld.get("url") != want_can or "@context" not in ld:
                    check(f"jsonld {rel}", False, str(ld.get("url")))
            # 0 JS / external / cookies
            scripts = re.findall(r"<script[^>]*>", text)
            if scripts != ['<script type="application/ld+json">']:
                check(f"js {rel}", False, str(scripts))
            for pat, label in [(r'\bsrc\s*=', "src"), (r"<img", "img"), (r"<iframe", "iframe"),
                               (r"<form", "form"), (r"@import", "import"), (r"url\(", "css-url"),
                               (r"document\.cookie", "cookie-js"), (r"Set-Cookie", "set-cookie"),
                               (r'rel="stylesheet"', "stylesheet"), (r"\bon\w+\s*=", "inline-handler")]:
                if re.search(pat, text): check(f"external {label} {rel}", False)
            for href in re.findall(r'<a [^>]*href="([^"]+)"', text):
                if href.startswith(("http://", "https://", "//")):
                    check(f"external-link {rel}", False, href)
                target = (p.parent / href).resolve()
                # directory links resolve to index.html
                if href.endswith("/"): target = target / "index.html"
                if not target.is_file(): check(f"broken-link {rel}", False, href)
            if "ROUT / Delplanche" not in text: check(f"attribution {rel}", False)
            if "<h1>" not in text or "<title>" not in text:
                check(f"structure {rel}", False)
        # llms / sitemap / robots / security
        llms = (base / "llms.txt").read_text(); full = (base / "llms-full.txt").read_text()
        ok = all(page_url(domain, "en", s) in llms for s in slugs) and "ROUT / Delplanche" in llms
        check(f"sites.{d}.llms", ok)
        ok = all(page_url(domain, l, s) in full for l in LANGS for s in slugs)
        check(f"sites.{d}.llms-full", ok, f"{len(full)} bytes")
        sm = (base / "sitemap.xml").read_text()
        locs = re.findall(r"<loc>([^<]+)</loc>", sm)
        want = {page_url(domain, l, s) for l in LANGS for s in slugs}
        check(f"sites.{d}.sitemap", set(locs) == want
              and sm.count('hreflang="') == len(want) * 4, f"{len(locs)} urls")
        check(f"sites.{d}.robots",
              f"Sitemap: https://{domain}/sitemap.xml" in (base / "robots.txt").read_text())
        sec = (base / ".well-known/security.txt").read_text()
        check(f"sites.{d}.security-txt", all(k in sec for k in
              ("Contact:", "Expires:", "Canonical:", "Preferred-Languages:")))
        st = json.loads((base / "security-status.json").read_text())
        check(f"sites.{d}.security-status", st["cookies"] == 0 and st["javascript"] == 0
              and st["externalRequests"] == 0 and st["pagesPerLanguage"] == per_lang)
    check("sites.total-html", total == 80, f"{total} html pages")
    check("sites.max-gz-under-40kb", maxgz < 40 * 1024, f"max {maxgz} gz bytes")
guard("sites", t_sites)

# 8 manifests + deterministic tarball
def verify_manifest(path, base):
    bad = []
    for line in path.read_text().splitlines():
        digest, rel = line.split("  ", 1)
        f = base / rel
        if not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != digest:
            bad.append(rel)
    return bad
def t_release():
    bad = verify_manifest(SPEC / "MANIFEST.sha256", SPEC)
    listed = {l.split("  ", 1)[1] for l in (SPEC / "MANIFEST.sha256").read_text().splitlines()}
    actual = {p.relative_to(SPEC).as_posix() for p in SPEC.rglob("*")
              if p.is_file() and p.name != "MANIFEST.sha256"}
    check("release.spec-manifest", not bad and listed == actual,
          f"{len(listed)} entries" + (f" bad={bad}" if bad else ""))
    bad = verify_manifest(ROOT / "MANIFEST.sha256", ROOT)
    check("release.root-manifest", not bad, f"bad={bad[:4]}" if bad else "verified")
    version = (SPEC / "VERSION").read_text().strip()
    tar_path = ROOT / "dist" / f"rout-spec-{version}.tar.gz"
    data = tar_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    recorded = (ROOT / "dist" / f"rout-spec-{version}.tar.gz.sha256").read_text().split()[0]
    check("release.tarball-sha256-file", digest == recorded, digest)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = tar.getmembers()
        names = [m.name for m in members]
        check("release.tarball-sorted-fixed-meta",
              names == sorted(names)
              and all(m.mtime == 1798502400 and m.uid == 0 and m.gid == 0
                      and m.mode == 0o644 for m in members),
              f"{len(members)} entries")
        ok = True
        for m in members:
            rel = m.name.split("/", 1)[1]
            ok = ok and tar.extractfile(m).read() == (SPEC / rel).read_bytes()
        check("release.tarball-matches-spec", ok)
    # double-build via the shipped builder, imported from this root
    import importlib.util
    spec_mod = importlib.util.spec_from_file_location(
        "build_release", ROOT / "tools/build_release.py")
    mod = importlib.util.module_from_spec(spec_mod); spec_mod.loader.exec_module(mod)
    a, b = mod.build_tarball(), mod.build_tarball()
    check("release.double-build-identical", a == b == data,
          f"sha256={hashlib.sha256(a).hexdigest()}")
guard("release", t_release)

fails = [r for r in results if not r[1]]
print(f"\n{len(results) - len(fails)}/{len(results)} checks PASS, {len(fails)} FAIL")
sys.exit(1 if fails else 0)
