#!/usr/bin/env python3
"""i18n gate: 0 English prose blocks on nl/fr/de pages. ROUT / Delplanche.

Reads the .md twins of each dist origin (clean prose, same text as the
HTML). A block (paragraph/list/table chunk, >= 8 words) on a nl/fr/de
page fails when it is identical to a block on the corresponding EN
page (untranslated copy), or when English stopwords dominate it
(>= 6 EN stopwords, >= 12% of words, and more than twice the target
language stopwords). Language-neutral blocks (code, URLs, hashes,
proper nouns, symbol matrices) carry no EN stopwords and pass.
Exit 1 on any finding, 0 otherwise. No network, no dependencies.
"""
import re
import sys
from pathlib import Path

EN_STOP = {"the", "and", "of", "to", "in", "is", "for", "with", "not",
           "are", "your", "you", "from", "that", "this", "on", "by", "an"}
TARGET_STOP = {
    "nl": {"de", "het", "een", "van", "en", "op", "te", "dat", "die",
           "niet", "met", "voor", "je", "zijn", "aan", "bij"},
    "fr": {"le", "la", "les", "des", "et", "est", "pas", "pour", "vous",
           "une", "du", "au", "aux", "dans", "sur", "qui"},
    "de": {"der", "die", "das", "und", "ist", "nicht", "mit", "für",
           "sie", "ein", "eine", "den", "von", "zu", "im", "am"},
}


def blocks(md_text):
    text = re.sub(r"^---\n.*?\n---\n", "", md_text, flags=re.S)
    out = []
    for chunk in re.split(r"\n\s*\n", text):
        chunk = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", chunk)
        chunk = re.sub(r"[#>*`_|-]+", " ", chunk)
        words = re.findall(r"[A-Za-zÀ-ÿ']+", chunk.lower())
        if len(words) >= 8:
            out.append((words, " ".join(words)))
    return out


def main(argv):
    findings = []
    checked = 0
    for root in argv[1:]:
        dist = Path(root)
        en_pages = sorted(p for p in dist.glob("*.md"))
        for lang in ("nl", "fr", "de"):
            for en_page in en_pages:
                page = dist / lang / en_page.name
                if not page.exists():
                    findings.append(f"MISSING {page}")
                    continue
                en_norm = {norm for _, norm in blocks(en_page.read_text())}
                for words, norm in blocks(page.read_text()):
                    checked += 1
                    if norm in en_norm:
                        findings.append(
                            f"ENGLISH-BLOCK duplicate-of-EN {page}: {norm[:90]}")
                        continue
                    en_hits = sum(w in EN_STOP for w in words)
                    tgt_hits = sum(w in TARGET_STOP[lang] for w in words)
                    if en_hits >= 6 and en_hits / len(words) >= 0.12 \
                            and en_hits > 2 * tgt_hits:
                        findings.append(
                            f"ENGLISH-BLOCK stopwords {page}: "
                            f"{en_hits}/{len(words)} EN vs {tgt_hits} {lang}: {norm[:90]}")
    for f in findings:
        print(f)
    print(f"i18n: {checked} blocks checked, {len(findings)} English blocks on nl/fr/de")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
