#!/usr/bin/env python3
"""Real ROUT rabbit logo -> RFC 9495 BIMI SVG Tiny PS. ROUT / Delplanche.
Source: Routbe/rout public/logo.svg (local clone e4f4c754, sha256 pinned in
README). Geometry preserved: path coordinates scaled from the source
20480-unit space (transform scale 0.1, flipped Y) into a 2048 viewBox and
rounded to integers (max error 0.5/2048 of canvas); relative segments are
recomputed from rounded absolute points so rounding cannot accumulate.
No script/image/use/gradient/animation/external reference/text.
"""
import hashlib, re
from pathlib import Path

SRC = Path.home() / "workspace/track6-web-public-20261229/repo/public/logo.svg"
OUT = Path(__file__).resolve().parent / "brand"
OUT.mkdir(parents=True, exist_ok=True)
raw = SRC.read_text()
print("source sha256", hashlib.sha256(raw.encode()).hexdigest(), "bytes", len(raw))
paths = re.findall(r'<path d="([^"]+)"/>', raw)
print("paths", len(paths))
TOKEN = re.compile(r"([MmCcLlHhVvZz])|(-?\d+(?:\.\d+)?)")

def convert(d):
    toks = [(m.group(1), m.group(2)) for m in TOKEN.finditer(d)]
    out, i, cmd = [], 0, None
    cx = cy = sx = sy = 0.0  # current/start in source units
    def nums(n):
        nonlocal i
        vals = []
        while len(vals) < n:
            if toks[i][0] is not None:
                raise ValueError(f"expected number, got {toks[i]}")
            vals.append(float(toks[i][1])); i += 1
        return vals
    def pt(x, y):  # source -> viewBox 2048, Y flipped
        return round(x / 10), round(2048 - y / 10)
    last = None  # last emitted absolute viewBox point
    while i < len(toks):
        if toks[i][0] is not None:
            cmd = toks[i][0]; i += 1
            if cmd in "Zz":
                out.append("Z"); cx, cy = sx, sy; last = pt(cx, cy); continue
        if cmd == "M":
            x, y = nums(2); cx, cy = sx, sy = x, y
            p = pt(x, y); out.append(f"M{p[0]} {p[1]}"); last = p; cmd = "L"
        elif cmd == "m":
            dx, dy = nums(2); cx += dx; cy += dy; sx, sy = cx, cy
            p = pt(cx, cy); out.append(f"M{p[0]} {p[1]}"); last = p; cmd = "l"
        elif cmd in "Cc":
            v = nums(6)
            if cmd == "c":
                pts = [(cx + v[0], cy + v[1]), (cx + v[2], cy + v[3]), (cx + v[4], cy + v[5])]
            else:
                pts = [(v[0], v[1]), (v[2], v[3]), (v[4], v[5])]
            cx, cy = pts[2]
            rel = []
            for px, py in pts:
                q = pt(px, py)
                rel.append((q[0] - last[0], q[1] - last[1]))
            out.append("c" + " ".join(f"{a} {b}" for a, b in rel))
            last = pt(cx, cy)
        elif cmd in "Ll":
            v = nums(2)
            if cmd == "l":
                cx += v[0]; cy += v[1]
            else:
                cx, cy = v
            p = pt(cx, cy); out.append(f"L{p[0]} {p[1]}"); last = p
        else:
            raise ValueError(f"unsupported command {cmd}")
    return "".join(out)

converted = [convert(d) for d in paths]
for name, title, accent in [
    ("rout.svg", "ROUT", None),
    ("rout-mail.svg", "ROUT Mail", "#B3261E"),
    ("rout-post.svg", "ROUT Post", "#1B365D"),
]:
    accent_rect = (f'<rect x="1720" y="1720" width="328" height="328" fill="{accent}"/>'
                   if accent else "")
    svg = ('<?xml version="1.0" encoding="UTF-8"?>\n'
           '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" '
           'viewBox="0 0 2048 2048" width="2048" height="2048">\n'
           f"<title>{title}</title>\n"
           '<rect x="0" y="0" width="2048" height="2048" fill="#F5F2EB"/>\n'
           + "".join(f'<path fill="#121314" d="{d}"/>\n' for d in converted)
           + accent_rect + "</svg>\n")
    (OUT / name).write_text(svg)
    print(name, len(svg), "bytes sha256", hashlib.sha256(svg.encode()).hexdigest())
# web logo (not BIMI): ink via currentColor, same geometry, no background
web = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2048 2048" '
       'fill="currentColor" role="img" aria-label="ROUT">'
       + "".join(f'<path d="{d}"/>' for d in converted) + "</svg>\n")
(OUT / "rout-logo-web.svg").write_text(web)
print("rout-logo-web.svg", len(web))
