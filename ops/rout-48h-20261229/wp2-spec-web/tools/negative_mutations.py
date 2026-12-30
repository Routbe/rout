#!/usr/bin/env python3
"""Negative mutations: copy the bundle, break one thing, refresh
manifests/tarball (so only the semantic check can fail), and require
validate.py to exit non-zero. One mutation (manifest-tamper) skips the
refresh to prove manifest verification itself."""
import hashlib, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def mutate(name, fn, refresh=True):
    with tempfile.TemporaryDirectory(prefix="wp2-mut-") as td:
        dst = Path(td) / "bundle"
        shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns("__pycache__", "REPORT.md"))
        fn(dst)
        if refresh:
            r = subprocess.run([sys.executable, str(dst / "tools/build_release.py")],
                               capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
        r = subprocess.run([sys.executable, str(dst / "tools/validate.py"),
                            "--root", str(dst)], capture_output=True, text=True)
        caught = r.returncode != 0
        first_fail = next((l for l in r.stdout.splitlines() if l.startswith("FAIL")), "")
        print(f"{'PASS' if caught else 'FAIL'}  mutation.{name}  {first_fail}")
        return caught

def sub(path, old, new):
    def f(dst):
        p = dst / path; t = p.read_text()
        assert old in t, f"{old!r} not in {path}"
        p.write_text(t.replace(old, new, 1))
    return f

def oversize(dst):
    p = dst / "sites/rout-be/en/index.html"
    blob = "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(2000))
    p.write_text(p.read_text().replace("</main>", f"<p>{blob}</p></main>"))

MUTS = [
  ("token-colour", sub("spec/tokens/design-tokens.json", '"#B3261E"', '"#B3261F"')),
  ("contrast-weaken", sub("spec/tokens/design-tokens.json",
                          '"fg": "#5E5B54"', '"fg": "#C9C4B8"')),
  ("bimi-script", sub("spec/brand/rout.svg", "</svg>", "<script>alert(1)</script></svg>")),
  ("bimi-profile", sub("spec/brand/rout-mail.svg", 'baseProfile="tiny-ps"', 'baseProfile="tiny"')),
  ("spec-executable", lambda d: (d / "spec/evil.py").write_text("print(1)\n")),
  ("origins-god-mode", sub("spec/contracts/origins.json", '"godMode": false', '"godMode": true')),
  ("hreflang-drop", sub("sites/routmail-eu/en/tiers.html",
                        '<link rel="alternate" hreflang="de"', '<link rel="alternate" hreflang="xx"')),
  ("canonical-wrong", sub("sites/routpost-eu/nl/consent.html",
                          'href="https://routpost.eu/nl/consent.html"',
                          'href="https://routpost.eu/nl/wrong.html"')),
  ("external-img", sub("sites/rout-be/en/index.html", "</main>",
                       '<img src="https://example.invalid/x.png"></main>')),
  ("inline-js", sub("sites/rout-be/en/index.html", "</body>",
                    "<script>alert(1)</script></body>")),
  ("cookie-js", sub("sites/docs-rout-be/en/index.html", "</main>",
                    "<p>document.cookie</p></main>")),
  ("antislop", sub("sites/routmail-eu/en/index.html", "</main>",
                   "<p>Our seamless platform will unlock synergy.</p></main>")),
  ("private-name", sub("sites/routpost-eu/en/index.html", "</main>",
                       "<p>Built by Jona personally.</p></main>")),
  ("at-r-post", sub("sites/routpost-eu/en/faq.html", "</main>",
                    "<p>Write to name@r.post today.</p></main>")),
  ("dot-you", sub("sites/rout-be/en/press.html", "</main>",
                  "<p>See rout.you for more.</p></main>")),
  ("llms-drop-url", sub("sites/routmail-eu/llms.txt",
                        "https://routmail.eu/en/tiers.html", "https://routmail.eu/en/gone.html")),
  ("jsonld-break", sub("sites/docs-rout-be/fr/spec.html",
                       '"url": "https://docs.rout.be/fr/spec.html"',
                       '"url": "https://wrong.invalid/"')),
  ("oversize-page", oversize),
  ("manifest-tamper", sub("spec/README.md", "rout-spec", "rout-spec-tampered"), False),
]

if __name__ == "__main__":
    results = []
    for mut in MUTS:
        name, fn = mut[0], mut[1]
        refresh = mut[2] if len(mut) > 2 else True
        results.append(mutate(name, fn, refresh))
    print(f"\n{sum(results)}/{len(results)} mutations caught")
    sys.exit(0 if all(results) else 1)
