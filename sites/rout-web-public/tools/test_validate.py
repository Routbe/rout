#!/usr/bin/env python3
"""Negative mutation tests: every validator must fail closed.

Each test copies the site source to a temp dir, applies one mutation and
asserts the named validator reports errors. A validator that cannot fail
is theatre.
"""
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build as builder  # noqa: E402
import validate  # noqa: E402

ROOT = builder.ROOT
IGNORE = shutil.ignore_patterns("public", "__pycache__")


class MutationCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = pathlib.Path(self.tmp) / "site"
        shutil.copytree(ROOT, self.root, ignore=IGNORE)
        builder.build(self.root / "public", root=self.root)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def errors_for(self, name):
        ctx = validate.Ctx(self.root)
        fn = dict(validate.VALIDATORS)[name]
        return fn(ctx)

    def mutate_json(self, rel, fn):
        path = self.root / rel
        doc = json.loads(path.read_text(encoding="utf-8"))
        fn(doc)
        path.write_text(json.dumps(doc, ensure_ascii=False),
                        encoding="utf-8")

    def mutate_text(self, rel, old, new):
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        assert old in text, f"{old!r} not in {rel}"
        path.write_text(text.replace(old, new, 1), encoding="utf-8")


class TestClean(MutationCase):
    def test_all_validators_pass_on_clean_tree(self):
        _, results = validate.run(self.root)
        for name, errors in results:
            self.assertEqual(errors, [], f"{name}: {errors}")


class TestStructure(MutationCase):
    def test_dropped_page_fails(self):
        self.mutate_json("content/routmail.en.json",
                         lambda d: d["pages"].pop("faq"))
        self.assertTrue(self.errors_for("1-structure"))

    def test_empty_section_fails(self):
        def break_it(doc):
            doc["pages"]["index"]["sections"][0][1] = ""
        self.mutate_json("content/routpost.de.json", break_it)
        self.assertTrue(self.errors_for("1-structure"))


class TestTokens(MutationCase):
    def test_colour_fails(self):
        self.mutate_json("design-tokens.json",
                         lambda d: d["color"].update(ink="#ff0000"))
        self.assertTrue(self.errors_for("2-tokens"))

    def test_radius_fails(self):
        self.mutate_json("design-tokens.json",
                         lambda d: d.update(radius="8px"))
        self.assertTrue(self.errors_for("2-tokens"))

    def test_css_drift_fails(self):
        self.mutate_text("public/routmail.eu/assets/site.css",
                         "border-radius:var(--radius)",
                         "border-radius:12px")
        self.assertTrue(self.errors_for("2-tokens"))


class TestHtml(MutationCase):
    def test_executable_script_fails(self):
        self.mutate_text("public/routmail.eu/index.html", "</body>",
                         "<script>alert(1)</script></body>")
        self.assertTrue(self.errors_for("3-html"))

    def test_external_image_fails(self):
        self.mutate_text(
            "public/routpost.eu/index.html", "</main>",
            '<img src="https://tracker.example/p.gif"></main>')
        self.assertTrue(self.errors_for("3-html"))

    def test_missing_hreflang_fails(self):
        self.mutate_text(
            "public/routmail.eu/nl/index.html",
            '<link rel="alternate" hreflang="de" '
            'href="https://routmail.eu/de/">', "")
        self.assertTrue(self.errors_for("3-html"))


class TestBudget(MutationCase):
    def test_oversized_page_fails(self):
        import os
        import random
        path = self.root / "public/routmail.eu/index.html"
        noise = "".join(random.Random(7).choices(
            "abcdefghijklmnopqrstuvwxyz0123456789", k=200000))
        path.write_text(path.read_text(encoding="utf-8") + noise,
                        encoding="utf-8")
        self.assertTrue(os.path.getsize(path) > 40000)
        self.assertTrue(self.errors_for("4-budget"))


class TestMetadata(MutationCase):
    def test_person_node_fails(self):
        self.mutate_text("public/routmail.eu/index.html",
                         '"@type": "Organization",\n   "name": "Delplanche"',
                         '"@type": "Person",\n   "name": "Delplanche"')
        self.assertTrue(self.errors_for("5-metadata"))

    def test_bimi_profile_fails(self):
        self.mutate_text("public/routpost.eu/brand/bimi.svg",
                         'baseProfile="tiny-ps"', 'baseProfile="tiny"')
        self.assertTrue(self.errors_for("5-metadata"))

    def test_sitemap_drift_fails(self):
        self.mutate_text("public/routmail.eu/sitemap.xml",
                         "https://routmail.eu/faq/",
                         "https://routmail.eu/faqx/")
        self.assertTrue(self.errors_for("5-metadata"))


class TestClaims(MutationCase):
    def test_banned_claim_fails(self):
        self.mutate_text("public/routpost.eu/index.html", "</main>",
                         "<p>Sign up now</p></main>")
        self.assertTrue(self.errors_for("6-claims"))

    def test_llms_nonclaim_removed_fails(self):
        self.mutate_text("public/routmail.eu/llms.txt",
                         "No signup, no mailbox", "Signup, mailbox")
        self.assertTrue(self.errors_for("6-claims"))

    def test_status_flip_fails(self):
        self.mutate_text(
            "public/routmail.eu/.well-known/security-status.json",
            '"status": "draft-not-live"', '"status": "live"')
        self.assertTrue(self.errors_for("6-claims"))


class TestRepro(MutationCase):
    def test_manifest_tamper_fails(self):
        path = self.root / "public/MANIFEST.sha256"
        lines = path.read_text(encoding="utf-8").splitlines()
        lines[0] = "0" * 64 + lines[0][64:]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertTrue(self.errors_for("7-repro"))

    def test_committed_drift_fails(self):
        self.mutate_text("public/routmail.eu/robots.txt",
                         "Allow: /", "Disallow: /")
        self.assertTrue(self.errors_for("7-repro"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
