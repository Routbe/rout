#!/usr/bin/env python3
import glob, json, os, re, sys
from PIL import Image
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); D=os.path.join(ROOT,"dist")
checks=[]
def ck(name,ok,detail=""): checks.append((name,bool(ok),detail))
truth=json.load(open(os.path.join(ROOT,"rout-spec/truth-graph.json")))
ck("truth org id",truth["org_id"]=="https://rout.be/#org")
ck("index governance",len(truth["index_governance"]["noindex"])>=5)
og=glob.glob(D+"/*/assets/preview/*-og-*.png"); sq=glob.glob(D+"/*/assets/preview/*-square-*.png")
ck("og previews 96",len(og)==96,str(len(og))); ck("square previews 96",len(sq)==96,str(len(sq)))
ck("og dims+size<150KB",all(Image.open(p).size==(1200,630) and os.path.getsize(p)<150_000 for p in og),
   f"max {max(os.path.getsize(p) for p in og)}")
ck("square dims",all(Image.open(p).size==(1200,1200) for p in sq))
for prod in truth["products"]:
    dom=prod["domain"]; base=f"{D}/{dom}/assets"
    man=json.load(open(f"{D}/{dom}/manifest.webmanifest"))
    purposes=[i["purpose"] for i in man["icons"]]
    ck(f"{dom} purposes separated",all(" " not in p for p in purposes) and
       {"any","maskable","monochrome"}<=set(purposes),str(purposes))
    apple=Image.open(f"{base}/apple-touch-icon.png")
    ck(f"{dom} apple 180 solid",apple.size==(180,180) and apple.convert("RGBA").getpixel((2,2))[3]==255)
    mask=Image.open(f"{base}/icon-maskable-512.png").convert("RGBA")
    # content differing from paper bg must fit 80% safe circle (r=204.8, center 256)
    px=mask.load(); worst=0
    for y in range(0,512,4):
        for x in range(0,512,4):
            if px[x,y][:3]!=(245,242,235):
                worst=max(worst,((x-256)**2+(y-256)**2)**.5)
    ck(f"{dom} maskable safe-zone",worst<=204.8,f"worst r={worst:.0f}")
    anyi=Image.open(f"{base}/icon-any-512.png").convert("RGBA")
    ck(f"{dom} any transparent",anyi.getpixel((2,2))[3]==0)
    ico=Image.open(f"{base}/favicon.ico"); ck(f"{dom} ico sizes",len(ico.info.get("sizes",[]))>=3,str(ico.info.get("sizes")))
    svg=open(f"{base}/icon.svg").read()
    ck(f"{dom} adaptive svg", "prefers-color-scheme:dark" in svg and prod["accent"] in svg)
    head=open(f"{D}/{dom}/head-snippet.html").read()
    ck(f"{dom} head icons/theme/fediverse",'sizes="32x32"' in head and "fediverse:creator" in head
       and head.count("theme-color")==2)
    facts=json.load(open(f"{D}/{dom}/.well-known/brand-facts.json"))
    ck(f"{dom} brand-facts org",facts["@id"]=="https://rout.be/#org" and facts["definition"]==prod["definition"])
    css=open(f"{base}/chrome.css").read()
    ck(f"{dom} chrome css",all(s in css for s in ["scrollbar-gutter:stable","border-radius:0","forced-colors","animation-timeline"]))
    bimi=open(f"{base}/bimi.svg").read()
    ck(f"{dom} bimi tiny-ps",'baseProfile="tiny-ps"' in bimi and "<title>" in bimi)
diags=glob.glob(D+"/diagrams/*.png"); webps=glob.glob(D+"/diagrams/*.webp")
ck("diagrams png 8 webp 8",len(diags)==8 and len(webps)==8,f"{len(diags)}/{len(webps)}")
ck("diagram iptc text",b"ROUT / Delplanche" in open(diags[0],'rb').read())
ck("avif BLOCKED honest",len(glob.glob(D+"/diagrams/*.avif"))==0)
sm=open(D+"/image-sitemap.xml").read(); ck("image sitemap entries",sm.count("<image:image>")==100,str(sm.count("<image:image>")))
objs=json.load(open(D+"/image-objects.jsonld")); ck("imageobject 100 org",len(objs)==100 and all(o["creator"]["@id"]=="https://rout.be/#org" for o in objs))
oe=glob.glob(D+"/*/oembed/*.json"); ck("oembed 96",len(oe)==96,str(len(oe)))
bench=json.load(open(D+"/qa/ai-citation-benchmark-100.json"))
ck("benchmark 100 / 25 per lang",len(bench)==100 and all(sum(1 for b in bench if b["lang"]==l)==25 for l in truth["languages"]))
caddy=open(D+"/rout-ops/caddy-discovery.fragment").read()
ck("caddy md negotiation Vary CORP",all(s in caddy for s in ["Vary Accept","text/markdown","Cross-Origin-Resource-Policy cross-origin"]))
for dom in ["rout.be","routmail.eu","routpost.eu"]:
    z=open(f"{D}/rout-ops/dns/{dom}.zone.fragment").read()
    ck(f"dns {dom} svcb/slots",all(s in z for s in ['HTTPS 1 . alpn="h3,h2"',"OPENPGPKEY","_atproto","google-site-verification"]))
mcp=json.load(open(D+"/docs.rout.be/.well-known/mcp-manifest.json"))
ck("mcp manifest read-only",mcp["tools"]==[] and mcp["org"]=="https://rout.be/#org")
# crop QA: central safe zone contains title area; simulate whatsapp square crop of og
sample=sorted(og)[0]; im=Image.open(sample); crop=im.crop((285,0,915,630))
ck("whatsapp centre crop non-blank",len(set(crop.resize((63,63)).getdata()))>5)
fails=[c for c in checks if not c[1]]
for n,ok,d in checks: print(("PASS " if ok else "FAIL ")+n+(" | "+d if d else ""))
print(f"TOTAL {len(checks)-len(fails)}/{len(checks)} PASS, {len(fails)} FAIL")
sys.exit(1 if fails else 0)
