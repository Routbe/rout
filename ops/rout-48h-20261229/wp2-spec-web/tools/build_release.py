#!/usr/bin/env python3
"""Deterministic rout-spec release: MANIFEST.sha256 inside spec/, then a
reproducible tar.gz (sorted, fixed mtime/owner/mode, gzip mtime 0),
built twice and proven byte-identical. Also writes root MANIFEST.sha256
covering spec/ + sites/ + tools/ + forensic/ (excluding itself, dist/,
REPORT.md)."""
import gzip, hashlib, io, tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec"
FIXED_MTIME = 1798502400  # 2026-12-29T00:00:00Z
VERSION = (SPEC / "VERSION").read_text().strip()

def sha256(b): return hashlib.sha256(b).hexdigest()

def spec_files():
    return sorted(p for p in SPEC.rglob("*") if p.is_file()
                  and p.name != "MANIFEST.sha256")

def write_spec_manifest():
    lines = [f"{sha256(p.read_bytes())}  {p.relative_to(SPEC).as_posix()}"
             for p in spec_files()]
    (SPEC / "MANIFEST.sha256").write_text("\n".join(lines) + "\n",
                                          encoding="utf-8", newline="\n")
    return len(lines)

def build_tarball() -> bytes:
    files = sorted(p for p in SPEC.rglob("*") if p.is_file())
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for p in files:
            data = p.read_bytes()
            info = tarfile.TarInfo(f"rout-spec-{VERSION}/" + p.relative_to(SPEC).as_posix())
            info.size = len(data); info.mtime = FIXED_MTIME
            info.uid = 0; info.gid = 0; info.uname = ""; info.gname = ""
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as gz:
        gz.write(buf.getvalue())
    return out.getvalue()

def write_root_manifest():
    lines = []
    for sub in ["spec", "sites", "tools", "forensic"]:
        for p in sorted((ROOT / sub).rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                lines.append(f"{sha256(p.read_bytes())}  {p.relative_to(ROOT).as_posix()}")
    lines.sort(key=lambda l: l.split("  ", 1)[1])
    (ROOT / "MANIFEST.sha256").write_text("\n".join(lines) + "\n",
                                          encoding="utf-8", newline="\n")
    return len(lines)

if __name__ == "__main__":
    n = write_spec_manifest()
    a, b = build_tarball(), build_tarball()
    assert a == b, "double build diverged"
    dist = ROOT / "dist"; dist.mkdir(exist_ok=True)
    name = f"rout-spec-{VERSION}.tar.gz"
    (dist / name).write_bytes(a)
    digest = sha256(a)
    (dist / f"{name}.sha256").write_text(f"{digest}  {name}\n",
                                         encoding="utf-8", newline="\n")
    m = write_root_manifest()
    print(f"spec manifest entries: {n}")
    print(f"tarball: dist/{name} bytes={len(a)} sha256={digest}")
    print(f"double-build identical: True")
    print(f"root manifest entries: {m}")
