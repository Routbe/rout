#!/usr/bin/env python3
"""SEO/GEO audit over routpost.eu dist — ROUT / Delplanche. Read-only."""
import html,json,re,sys
from pathlib import Path
D=Path(sys.argv[1] if len(sys.argv)>1 else Path.home()/"workspace/blokb-routpost-20261230/site/dist/routpost-eu")
pages=sorted(p for p in D.rglob("*.html"))
checks=[]; titles={}
def ck(name,ok,detail=""): checks.append((name,bool(ok),detail))
ck("32 pages",len(pages)==32,str(len(pages)))
for p in pages:
 t=p.read_text(); rel=str(p.relative_to(D))
 ck(f"{rel} canonical", 'rel="canonical" href="https://routpost.eu/' in t)
 ck(f"{rel} hreflang x5", t.count('rel="alternate" hreflang=')>=5,str(t.count('hreflang=')))
 ck(f"{rel} x-default", 'hreflang="x-default"' in t)
 m=re.search(r'<script type="application/ld\+json">(.*?)</script>',t,re.S)
 ok=False
 if m:
  try: d=json.loads(m.group(1)); ok="@graph" in d or "@type" in d
  except Exception: ok=False
 ck(f"{rel} JSON-LD @graph parses",ok)
 ck(f"{rel} og+twitter", 'property="og:title"' in t and 'name="twitter:card"' in t)
 dm=re.search(r'name="description" content="([^"]+)"',t)
 ck(f"{rel} description 50-200", dm and 50<=len(html.unescape(dm.group(1)))<=200, str(len(html.unescape(dm.group(1)))) if dm else "none")
 ck(f"{rel} no external src/href", not re.search(r'(?:src|href)="https?://(?!routpost\.eu|rout\.be|routmail\.eu)',t))
 ck(f"{rel} no data: URI", "data:" not in t)
 tm=re.search(r"<title>([^<]+)</title>",t); titles.setdefault(tm.group(1) if tm else "",[]).append(rel)
ck("titles unique per page",all(len(v)==1 for v in titles.values()),str({k:v for k,v in titles.items() if len(v)>1})[:200])
sm=(D/"sitemap.xml").read_text(); ck("sitemap 24 URLs",sm.count("<loc>")==24,str(sm.count("<loc>")))
ck("robots sitemap+llms",(D/"robots.txt").exists() and "sitemap" in (D/"robots.txt").read_text().lower())
for f in ["llms.txt","llms-full.txt",".well-known/security.txt","manifest.webmanifest","sri.json","provenance.json","MANIFEST.sha256"]:
 ck(f"exists {f}",(D/f).exists())
ll=(D/"llms.txt").read_text(); ck("llms.txt names ROUT // POST + consent","ROUT" in ll and "consent" in ll.lower())
fails=[c for c in checks if not c[1]]
print(f"{len(checks)-len(fails)}/{len(checks)} PASS")
for n,_,d in fails: print("FAIL",n,d)
sys.exit(1 if fails else 0)
