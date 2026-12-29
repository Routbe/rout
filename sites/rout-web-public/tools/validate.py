#!/usr/bin/env python3
"""Seven fail-closed validators for rout-web-public. Stdlib only, no network.

1 structure   exact page sets (routmail 7, routpost 6) x 4 languages, parity
2 tokens      monochrome brutalism tokens; CSS is a byte-exact render
3 html        0 JS, 0 external requests, 0 cookies/forms/iframes, hreflang
4 budget      gzip(HTML + CSS) < 40 KB for every page
5 metadata    JSON-LD graph, sitemap hreflang, BIMI SVG Tiny P/S, robots
6 claims      hard non-claims in llms.txt, banned claims absent, llms-full
              and security-status.json consistent with source (zero drift)
7 repro       double build bit-identical, MANIFEST.sha256 exact, committed
              public/ equals a fresh build

Exit 0 only if all seven pass. Unknown/missing input fails closed.
"""
import argparse
import gzip
import hashlib
import json
import pathlib
import re
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build as builder  # noqa: E402

LANGS = ["en", "nl", "fr", "de"]
EXPECTED_PAGES = {
    "routmail": ["index", "how-it-works", "security", "privacy", "handles",
                 "status", "faq"],
    "routpost": ["index", "how-it-works", "anti-tracking", "consent",
                 "transparency", "status"],
}
ALLOWED_LINK_HOSTS = {"rout.be", "routmail.eu", "routpost.eu", "schema.org"}
BANNED_CLAIMS = [
    "sign up now", "sign up today", "create your account", "get started now",
    "now available", "available now", "launching soon", "coming soon",
    "join the waitlist", "join waitlist", "100% secure", "guaranteed",
    "zero-knowledge", "unbreakable", "military-grade", "bank-grade",
    "nu beschikbaar", "meld je nu aan", "binnenkort beschikbaar",
    "bientôt disponible", "inscrivez-vous maintenant",
    "jetzt verfügbar", "jetzt registrieren", "bald verfügbar",
]
BUDGET_BYTES = 40 * 1024


class Ctx:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.public = self.root / "public"
        self.ui = json.loads(
            (self.root / "content" / "ui.json").read_text(encoding="utf-8"))
        self.tokens = json.loads(
            (self.root / "design-tokens.json").read_text(encoding="utf-8"))
        self.contents = {}
        for site_key in EXPECTED_PAGES:
            self.contents[site_key] = {}
            for lang in LANGS:
                path = self.root / "content" / f"{site_key}.{lang}.json"
                self.contents[site_key][lang] = json.loads(
                    path.read_text(encoding="utf-8"))

    def html_files(self):
        for site_key, site in sorted(self.ui["sites"].items()):
            for lang in LANGS:
                for slug in site["pages"]:
                    yield site_key, site, lang, slug, builder.file_path(
                        self.public, site["domain"], lang, slug)


def v1_structure(ctx):
    errors = []
    if ctx.ui.get("langs") != LANGS:
        errors.append(f"langs must be {LANGS}")
    if set(ctx.ui.get("sites", {})) != set(EXPECTED_PAGES):
        errors.append("sites must be exactly routmail + routpost")
    for site_key, expected in EXPECTED_PAGES.items():
        site = ctx.ui["sites"].get(site_key, {})
        if site.get("pages") != expected:
            errors.append(f"{site_key} pages {site.get('pages')} != {expected}")
        for lang in LANGS:
            pages = ctx.contents[site_key][lang].get("pages", {})
            if sorted(pages) != sorted(expected):
                errors.append(f"{site_key}.{lang} page keys drift")
                continue
            for slug in expected:
                page = pages[slug]
                for field in ("title", "description", "lede"):
                    if not str(page.get(field, "")).strip():
                        errors.append(f"{site_key}.{lang}.{slug} empty {field}")
                if len(page.get("description", "")) > 200:
                    errors.append(f"{site_key}.{lang}.{slug} description >200")
                diagram = page.get("diagram", [])
                if not (3 <= len(diagram) <= 5) or not all(diagram):
                    errors.append(f"{site_key}.{lang}.{slug} diagram shape")
                sections = page.get("sections", [])
                if len(sections) != 3:
                    errors.append(f"{site_key}.{lang}.{slug} sections != 3")
                for sec in sections:
                    if len(sec) != 2 or not all(str(s).strip() for s in sec):
                        errors.append(f"{site_key}.{lang}.{slug} bad section")
            # section/diagram parity against English
            en = ctx.contents[site_key]["en"]["pages"]
            for slug in expected:
                if slug not in pages or slug not in en:
                    continue
                if len(pages[slug].get("diagram", [])) != len(en[slug].get("diagram", [])):
                    errors.append(f"{site_key}.{lang}.{slug} diagram parity")
    for lang in LANGS:
        ui = ctx.ui["ui"].get(lang, {})
        for key in ("banner", "skip", "language", "diagram",
                    "footerAttribution", "footerStatic", "nonClaimsTitle"):
            if not str(ui.get(key, "")).strip():
                errors.append(f"ui.{lang} missing {key}")
        if ui.get("footerAttribution") != "ROUT / Delplanche":
            errors.append(f"ui.{lang} attribution must be ROUT / Delplanche")
    return errors


def _is_monochrome(value):
    m = re.fullmatch(r"#([0-9a-f]{6})", value)
    if not m:
        return False
    h = m.group(1)
    return h[0:2] == h[2:4] == h[4:6]


def v2_tokens(ctx):
    errors = []
    tokens = ctx.tokens
    if tokens.get("radius") != "0":
        errors.append("radius token must be 0")
    for group in ("color", "colorDark"):
        for name, value in tokens.get(group, {}).items():
            if not _is_monochrome(value):
                errors.append(f"{group}.{name}={value} not monochrome")
    css_expected = builder.render_css(tokens)
    for banned in ("gradient", "box-shadow", "text-shadow", "blur(",
                   "@import", "@font-face", "animation", "transition",
                   "url("):
        if banned in css_expected:
            errors.append(f"css contains banned {banned}")
    for radius in re.findall(r"border-radius:([^;}]+)", css_expected):
        if radius.strip() not in ("0", "var(--radius)"):
            errors.append(f"non-zero border-radius {radius}")
    for site in ctx.ui["sites"].values():
        css_path = ctx.public / site["domain"] / "assets" / "site.css"
        if not css_path.exists():
            errors.append(f"missing css for {site['domain']}")
        elif css_path.read_text(encoding="utf-8") != css_expected:
            errors.append(f"css drift for {site['domain']}")
    return errors


def v3_html(ctx):
    errors = []
    for site_key, site, lang, slug, path in ctx.html_files():
        label = f"{site['domain']} {lang}/{slug}"
        if not path.exists():
            errors.append(f"{label} missing file")
            continue
        text = path.read_text(encoding="utf-8")
        if f'<html lang="{lang}">' not in text:
            errors.append(f"{label} lang attr")
        for script in re.findall(r"<script([^>]*)>", text):
            if 'type="application/ld+json"' not in script:
                errors.append(f"{label} executable script {script}")
        for banned in ("<form", "<iframe", "<img", "localStorage",
                       "sessionStorage", "document.cookie", "onclick",
                       "onload", "javascript:"):
            if banned in text:
                errors.append(f"{label} contains {banned}")
        # external requests: any src=/href= to http(s) must be an <a> to an
        # allowlisted host; resource loads must be same-origin paths.
        for tag, attr, url in re.findall(
                r"<(\w+)[^>]*\b(src|href)=\"([^\"]+)\"", text):
            if url.startswith(("http://", "https://")):
                host = re.sub(r"^https?://", "", url).split("/")[0]
                if tag != "a" and not (tag == "link" and attr == "href"):
                    errors.append(f"{label} external load {tag} {url}")
                if host not in ALLOWED_LINK_HOSTS:
                    errors.append(f"{label} link host not allowed {host}")
            elif url.startswith("//"):
                errors.append(f"{label} protocol-relative url {url}")
        canonical = f"https://{site['domain']}{builder.page_path(lang, slug)}"
        if f'<link rel="canonical" href="{canonical}">' not in text:
            errors.append(f"{label} canonical")
        for alt in LANGS + ["x-default"]:
            target = "en" if alt == "x-default" else alt
            needle = (f'hreflang="{alt}" href="https://{site["domain"]}'
                      f'{builder.page_path(target, slug)}"')
            if needle not in text:
                errors.append(f"{label} hreflang {alt}")
        if "<figure class=\"diagram\">" not in text or "<svg" not in text:
            errors.append(f"{label} inline svg diagram missing")
        import html as _html
        if _html.escape(ctx.ui["ui"][lang]["banner"], quote=True) not in text:
            errors.append(f"{label} draft banner missing")
        if "ROUT / Delplanche" not in text:
            errors.append(f"{label} attribution missing")
    return errors


def v4_budget(ctx):
    errors = []
    sizes = {}
    for site_key, site, lang, slug, path in ctx.html_files():
        if not path.exists():
            errors.append(f"missing {path}")
            continue
        css = (ctx.public / site["domain"] / "assets" / "site.css")
        payload = path.read_bytes() + css.read_bytes()
        gz = len(gzip.compress(payload, compresslevel=9, mtime=0))
        sizes[f"{site['domain']}{builder.page_path(lang, slug)}"] = gz
        if gz >= BUDGET_BYTES:
            errors.append(f"{site['domain']} {lang}/{slug} gz {gz} >= 40KB")
    ctx.sizes = sizes
    return errors


def v5_metadata(ctx):
    errors = []
    for site_key, site, lang, slug, path in ctx.html_files():
        label = f"{site['domain']} {lang}/{slug}"
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        m = re.search(r'<script type="application/ld\+json">\n(.*?)\n</script>',
                      text, re.S)
        if not m:
            errors.append(f"{label} json-ld missing")
            continue
        try:
            doc = json.loads(m.group(1))
        except json.JSONDecodeError as exc:
            errors.append(f"{label} json-ld parse {exc}")
            continue
        graph = doc.get("@graph", [])
        types = [node.get("@type") for node in graph]
        if "Person" in types:
            errors.append(f"{label} Person node forbidden")
        names = {node.get("name") for node in graph
                 if node.get("@type") == "Organization"}
        if names != {"ROUT", "Delplanche"}:
            errors.append(f"{label} org names {names}")
        ids = {node.get("@id") for node in graph}
        for needed in ("https://rout.be/#organization",
                       "https://rout.be/#delplanche",
                       f"https://{site['domain']}/#website"):
            if needed not in ids:
                errors.append(f"{label} graph id {needed}")
        webpage = [n for n in graph if n.get("@type") == "WebPage"]
        canonical = f"https://{site['domain']}{builder.page_path(lang, slug)}"
        if len(webpage) != 1 or webpage[0].get("url") != canonical:
            errors.append(f"{label} webpage url")
        elif webpage[0].get("inLanguage") != lang:
            errors.append(f"{label} webpage inLanguage")
    for site_key, site in sorted(ctx.ui["sites"].items()):
        domain = site["domain"]
        base = ctx.public / domain
        # sitemap hreflang completeness
        try:
            tree = ET.parse(base / "sitemap.xml")
        except Exception as exc:  # noqa: BLE001 - fail closed with message
            errors.append(f"{domain} sitemap parse {exc}")
            continue
        ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9",
              "xhtml": "http://www.w3.org/1999/xhtml"}
        locs = [el.text for el in tree.getroot().findall("sm:url/sm:loc", ns)]
        expected = sorted(
            f"https://{domain}{builder.page_path(lang, slug)}"
            for lang in LANGS for slug in site["pages"])
        if sorted(locs) != expected:
            errors.append(f"{domain} sitemap loc set drift")
        for url_el in tree.getroot().findall("sm:url", ns):
            alts = {el.get("hreflang")
                    for el in url_el.findall("xhtml:link", ns)}
            if alts != set(LANGS + ["x-default"]):
                errors.append(f"{domain} sitemap hreflang set {alts}")
                break
        robots = (base / "robots.txt").read_text(encoding="utf-8") \
            if (base / "robots.txt").exists() else ""
        if f"Sitemap: https://{domain}/sitemap.xml" not in robots:
            errors.append(f"{domain} robots sitemap line")
        # BIMI SVG Tiny P/S
        bimi_path = base / "brand" / "bimi.svg"
        if not bimi_path.exists():
            errors.append(f"{domain} bimi missing")
            continue
        bimi = bimi_path.read_bytes()
        if len(bimi) > 32 * 1024:
            errors.append(f"{domain} bimi >32KiB")
        try:
            root = ET.fromstring(bimi)
        except ET.ParseError as exc:
            errors.append(f"{domain} bimi xml {exc}")
            continue
        if root.get("version") != "1.2" or \
                root.get("baseProfile") != "tiny-ps":
            errors.append(f"{domain} bimi profile")
        if root.get("width") != root.get("height"):
            errors.append(f"{domain} bimi not square")
        children = list(root)
        if not children or not children[0].tag.endswith("title") or \
                (children[0].text or "") != "ROUT":
            errors.append(f"{domain} bimi first child must be title ROUT")
        bimi_text = bimi.decode("utf-8")
        for banned in ("<script", "href=", "url(", "<image", "<a "):
            if banned in bimi_text:
                errors.append(f"{domain} bimi contains {banned}")
        fills = set(re.findall(r'fill="(#[0-9a-f]{6})"', bimi_text))
        if len(fills) < 2 or not all(_is_monochrome(f) for f in fills):
            errors.append(f"{domain} bimi fills {fills}")
        lockup = (base / "brand" / "lockup.svg")
        if not lockup.exists() or site["lockup"] not in \
                lockup.read_text(encoding="utf-8"):
            errors.append(f"{domain} lockup svg")
    return errors


def v6_claims(ctx):
    errors = []
    for site_key, site in sorted(ctx.ui["sites"].items()):
        domain = site["domain"]
        base = ctx.public / domain
        llms = (base / "llms.txt").read_text(encoding="utf-8") \
            if (base / "llms.txt").exists() else ""
        for item in site["nonClaims"]["en"]:
            if item not in llms:
                errors.append(f"{domain} llms.txt missing non-claim: {item}")
        expected_llms = builder.render_llms(
            site_key, site, ctx.ui, ctx.contents)
        if llms != expected_llms:
            errors.append(f"{domain} llms.txt drift")
        full = (base / "llms-full.txt").read_text(encoding="utf-8") \
            if (base / "llms-full.txt").exists() else ""
        if full != builder.render_llms_full(
                site_key, site, ctx.ui, ctx.contents):
            errors.append(f"{domain} llms-full.txt drift")
        status_path = base / ".well-known" / "security-status.json"
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{domain} security-status parse {exc}")
            continue
        if status.get("schema") != "rout.security-status/v1" or \
                status.get("status") != "draft-not-live" or \
                status.get("phase") != "1" or \
                status.get("signup") is not False or \
                status.get("cookies") is not False or \
                status.get("javascript") is not False or \
                status.get("organization") != "ROUT" or \
                status.get("publisher") != "Delplanche":
            errors.append(f"{domain} security-status fields")
        if status_path.read_text(encoding="utf-8") != \
                builder.render_security_status(site, ctx.ui):
            errors.append(f"{domain} security-status drift")
    # banned claims anywhere in generated output
    for path in sorted(ctx.public.rglob("*")):
        if path.is_file() and path.suffix in (".html", ".txt", ".json",
                                              ".xml", ".svg", ".css"):
            text = path.read_text(encoding="utf-8").lower()
            for claim in BANNED_CLAIMS:
                if claim in text:
                    errors.append(
                        f"banned claim '{claim}' in "
                        f"{path.relative_to(ctx.public)}")
    return errors


def _tree_hashes(base):
    result = {}
    for path in sorted(pathlib.Path(base).rglob("*")):
        if path.is_file():
            result[path.relative_to(base).as_posix()] = hashlib.sha256(
                path.read_bytes()).hexdigest()
    return result


def v7_repro(ctx):
    errors = []
    manifest_path = ctx.public / "MANIFEST.sha256"
    if not manifest_path.exists():
        return ["MANIFEST.sha256 missing"]
    manifest = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        digest, _, rel = line.partition("  ")
        manifest[rel] = digest
    actual = _tree_hashes(ctx.public)
    actual.pop("MANIFEST.sha256", None)
    if manifest != actual:
        errors.append("MANIFEST.sha256 does not match public/ tree")
    if list(manifest) != sorted(manifest):
        errors.append("MANIFEST.sha256 not sorted")
    with tempfile.TemporaryDirectory() as tmp:
        first = pathlib.Path(tmp) / "a"
        second = pathlib.Path(tmp) / "b"
        builder.build(first, root=ctx.root)
        builder.build(second, root=ctx.root)
        if _tree_hashes(first) != _tree_hashes(second):
            errors.append("double build not bit-identical")
        if _tree_hashes(first) != _tree_hashes(ctx.public):
            errors.append("committed public/ drifts from fresh build")
    return errors


VALIDATORS = [
    ("1-structure", v1_structure),
    ("2-tokens", v2_tokens),
    ("3-html", v3_html),
    ("4-budget", v4_budget),
    ("5-metadata", v5_metadata),
    ("6-claims", v6_claims),
    ("7-repro", v7_repro),
]


def run(root):
    ctx = Ctx(root)
    results = []
    for name, fn in VALIDATORS:
        try:
            errors = fn(ctx)
        except Exception as exc:  # noqa: BLE001 - fail closed
            errors = [f"validator crashed: {exc!r}"]
        results.append((name, errors))
    return ctx, results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(builder.ROOT))
    args = parser.parse_args(argv)
    ctx, results = run(args.root)
    failed = 0
    for name, errors in results:
        if errors:
            failed += 1
            print(f"FAIL {name}")
            for error in errors[:20]:
                print(f"  - {error}")
        else:
            print(f"PASS {name}")
    if getattr(ctx, "sizes", None):
        biggest = max(ctx.sizes.items(), key=lambda kv: kv[1])
        print(f"pages={len(ctx.sizes)} max-gzip-html+css="
              f"{biggest[1]}B ({biggest[0]}) budget={BUDGET_BYTES}B")
    print("RESULT " + ("FAIL" if failed else "PASS") +
          f" ({len(results) - failed}/{len(results)} validators)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
