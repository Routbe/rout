#!/usr/bin/env python3
"""ADR-DISCOVERY-001 + Tier-Omega icon/preview/GEO/DNS factory.
Deterministic, zero-tracking. Source of truth: rout-spec/truth-graph.json
(written by this script first, then read back for every artifact).
Raster: PIL + Chromium-rendered rabbit alpha (logo-1024.png).
AVIF/C2PA-signing: honestly BLOCKED (no encoder/cert in sandbox)."""
import hashlib, io, json, os, re, shutil, struct, zlib
from PIL import Image, ImageDraw, ImageFont, ImageFilter
from PIL.PngImagePlugin import PngInfo

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "dist")
FD = "/usr/share/fonts/truetype/dejavu/"
def font(name, size): return ImageFont.truetype(FD + name, size)
SERIF = lambda s: font("DejaVuSerif-Bold.ttf", s)
SANS = lambda s: font("DejaVuSans.ttf", s)
SANSB = lambda s: font("DejaVuSans-Bold.ttf", s)
MONO = lambda s: font("DejaVuSansMono.ttf", s)

PAPER=(245,242,235); CARD=(252,251,248); INK=(18,19,20); GREY=(94,91,84)
GRID=(216,211,200); DARKBG=(11,12,13); DARKINK=(242,239,233)
def hx(c): return "#%02X%02X%02X" % c

LANGS = ["en","nl","fr","de"]
PAGE_TITLES = {
 "index":{"en":"Overview","nl":"Overzicht","fr":"Aperçu","de":"Übersicht"},
 "architecture":{"en":"Architecture","nl":"Architectuur","fr":"Architecture","de":"Architektur"},
 "security":{"en":"Security","nl":"Beveiliging","fr":"Sécurité","de":"Sicherheit"},
 "compare":{"en":"Comparison","nl":"Vergelijking","fr":"Comparaison","de":"Vergleich"},
 "inspector":{"en":"Live Inspector","nl":"Live-inspector","fr":"Inspecteur en direct","de":"Live-Inspektor"},
 "compiler":{"en":"CID Compiler","nl":"CID-compiler","fr":"Compilateur CID","de":"CID-Compiler"},
 "editions":{"en":"Editions","nl":"Edities","fr":"Éditions","de":"Ausgaben"},
 "identity":{"en":"Identity","nl":"Identiteit","fr":"Identité","de":"Identität"},
 "protocols":{"en":"Protocols","nl":"Protocollen","fr":"Protocoles","de":"Protokolle"},
 "api":{"en":"API Reference","nl":"API-referentie","fr":"Référence API","de":"API-Referenz"},
 "legal":{"en":"Legal","nl":"Wettelijk","fr":"Mentions légales","de":"Impressum"},
 "privacy":{"en":"Privacy","nl":"Privacy","fr":"Confidentialité","de":"Datenschutz"},
}
TRUTH = {
 "schema":"rout-truth-graph/1","org_id":"https://rout.be/#org",
 "attribution":"ROUT / Delplanche","tracking":"none","cookies":"none","ip_logging":"none",
 "languages":LANGS,
 "products":[
  {"id":"rout","domain":"rout.be","wordmark":["rout","",".be"],"accent":"#121314","accent_dark":"#F2EFE9",
   "pages":["index","identity","security","legal"],
   "definition":"Sovereign Digital Identity OS: passkeys, profiles at rout.be/@handle, Login with ROUT.",
   "not":"Not a mailbox and not a newsletter platform."},
  {"id":"routmail","domain":"routmail.eu","wordmark":["rout","mail",".eu"],"accent":"#B3261E","accent_dark":"#E04F45",
   "pages":["index","architecture","security","compare","inspector","legal","privacy","protocols"],
   "definition":"Zero-Disk Rust SMTP privacy router. No mailbox, 0 mail bodies on disk; policy signed client-side (Ed25519 AND ML-DSA-65), Native-Only Lock.",
   "not":"Not webmail, not a mailbox, no mail storage on the server."},
  {"id":"routpost","domain":"routpost.eu","wordmark":["rout","post",".eu"],"accent":"#1B365D","accent_dark":"#8FB0E8",
   "pages":["index","architecture","security","compare","compiler","editions","legal","privacy"],
   "definition":"Newsletter engine with deterministic CID anti-tracking compiler: 0 tracking pixels, 0 external requests, RFC 8058 one-click unsubscribe.",
   "not":"Not an ad tracker and not a social feed."},
  {"id":"docs","domain":"docs.rout.be","wordmark":["docs.rout","",".be"],"accent":"#3A4149","accent_dark":"#9AA5B1",
   "pages":["index","protocols","api","security"],
   "definition":"Public protocol and developer documentation for ROUT, generated from rout-spec.",
   "not":"Not a developer console; no accounts or keys here."}],
 "same_as":["https://github.com/Routbe","https://rout.be/","https://routmail.eu/","https://routpost.eu/"],
 "rfc_facts":["RFC 5321 SMTP","RFC 6376 DKIM","RFC 7208 SPF","RFC 7489 DMARC","RFC 8058 one-click unsubscribe",
   "RFC 8610 CDDL","RFC 9116 security.txt","RFC 9421 HTTP signatures","RFC 9460 HTTPS/SVCB","RFC 9495 BIMI SVG Tiny P/S"],
 "index_governance":{
   "index":["public product pages","architecture/security/compare","docs and protocol specs","public editions with consent proof"],
   "noindex":["empty profiles","temporary tokens","error states 404/50x","protocol subdomains mta-sts/bimi/openpgpkey/autoconfig",
              "private or expired objects","preview fallback cards"]},
 "theme":{"paper":"#F5F2EB","card":"#FCFBF8","ink":"#121314","grey":"#5E5B54","grid":"#D8D3C8",
          "dark_bg":"#0B0C0D","dark_ink":"#F2EFE9","radius_px":0},
}
def w(rel, data):
    p=os.path.join(OUT,rel); os.makedirs(os.path.dirname(p),exist_ok=True)
    mode="wb" if isinstance(data,bytes) else "w"
    with open(p,mode) as f: f.write(data)
    return p
def sha(b): return hashlib.sha256(b).hexdigest()
def png_bytes(img, iptc=False):
    buf=io.BytesIO(); info=None
    if iptc:
        info=PngInfo()
        info.add_text("Creator","ROUT / Delplanche"); info.add_text("Credit","ROUT / Delplanche")
        info.add_text("License","https://rout.be/#org")
        xmp=('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
             '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/">'
             '<dc:creator><rdf:Seq><rdf:li>ROUT / Delplanche</rdf:li></rdf:Seq></dc:creator>'
             '<photoshop:Credit>ROUT / Delplanche</photoshop:Credit></rdf:Description></rdf:RDF></x:xmpmeta>')
        info.add_itxt("XML:com.adobe.xmp",xmp)
    img.save(buf,"PNG",optimize=True,pnginfo=info); return buf.getvalue()

# --- rabbit alpha ---
logo=Image.open(os.path.join(ROOT,"logo-1024.png")).convert("RGBA")
bbox=logo.getbbox(); rabbit=logo.crop(bbox)
alpha=rabbit.split()[3]
def rabbit_img(size, color, frac=0.78, thicken=False):
    img=Image.new("RGBA",(size,size),(0,0,0,0))
    t=int(size*frac); a=alpha.copy()
    if thicken: a=a.filter(ImageFilter.MaxFilter(9))
    a=a.resize((t,int(t*alpha.height/alpha.width)),Image.LANCZOS)
    if a.height>size: a=a.resize((int(size*alpha.width/alpha.height),size),Image.LANCZOS)
    layer=Image.new("RGBA",a.size,color+(255,)); layer.putalpha(a)
    img.alpha_composite(layer,((size-a.width)//2,(size-a.height)//2)); return img
def solid(size,bg,color,frac=0.72):
    img=Image.new("RGBA",(size,size),bg+(255,)); img.alpha_composite(rabbit_img(size,color,frac)); return img
def rgb(c): return tuple(int(c[i:i+2],16) for i in (1,3,5))

# --- text layout: wrap + autofit, every drawn string recorded for the
# bounding-box validator (factory/validate.py recomputes widths from
# dist/qa/text-layout.json and fails on any overflow/truncation). ---
LAYOUT=[]
FONT_FILES={"serif":"DejaVuSerif-Bold.ttf","sans":"DejaVuSans.ttf",
            "sansb":"DejaVuSans-Bold.ttf","mono":"DejaVuSansMono.ttf"}
FONT_FNS={"serif":SERIF,"sans":SANS,"sansb":SANSB,"mono":MONO}
_measure=ImageDraw.Draw(Image.new("RGB",(8,8)))
def text_w(text,kind,size): return _measure.textlength(text,font=FONT_FNS[kind](size))
def wrap_lines(text,kind,size,max_w):
    # break opportunities: spaces, and after + / - inside long tokens
    # (e.g. Ed25519+ML-DSA, rout.be/@handle) so no word can overflow.
    tokens=[]
    for word in text.split(" "):
        parts=re.split(r"(?<=[+/\-])",word)
        for i,p in enumerate(parts):
            if p: tokens.append(p if i==0 else p)
        tokens.append(" ")
    if tokens and tokens[-1]==" ": tokens.pop()
    lines=[]; cur=""
    for tok in tokens:
        trial=cur+tok
        if cur.strip() and text_w(trial.rstrip(),kind,size)>max_w:
            lines.append(cur.rstrip()); cur=tok.lstrip() if tok!=" " else ""
        else: cur=trial
    if cur.strip(): lines.append(cur.rstrip())
    return lines
def draw_fitted(d,ctx,label,text,kind,size,x,y,max_w,fill,safe,min_size=14,align="left"):
    """Shrink font until the single line fits max_w; record bbox. Never truncates."""
    s=size
    while s>min_size and text_w(text,kind,s)>max_w: s-=1
    w=text_w(text,kind,s)
    assert w<=max_w,(ctx,label,text,w,max_w)
    dx=x if align=="left" else x+(max_w-w)/2
    d.text((dx,y),text,font=FONT_FNS[kind](s),fill=fill)
    LAYOUT.append({"file":ctx,"label":label,"text":text,"font":FONT_FILES[kind],
                   "size":s,"x":round(dx,1),"y":y,"w":round(w,1),"h":round(s*1.25,1),
                   "safe":safe})
    return s
def draw_wrapped(d,ctx,label,text,kind,size,x,y,max_w,fill,safe,line_h=None,max_lines=4,min_size=16):
    """Word-wrap full text (no slicing/ellipsis); shrink until <=max_lines."""
    s=size
    while s>min_size and len(wrap_lines(text,kind,s,max_w))>max_lines: s-=1
    lines=wrap_lines(text,kind,s,max_w)
    assert len(lines)<=max_lines and "".join(lines).replace(" ","")==text.replace(" ",""),(ctx,label,lines)
    lh=line_h or int(s*1.32)
    for i,line in enumerate(lines):
        draw_fitted(d,ctx,f"{label}[{i}]",line,kind,s,x,y+i*lh,max_w,fill,safe,min_size=min_size)
    LAYOUT.append({"file":ctx,"label":label+"-full","text":text,"font":FONT_FILES[kind],
                   "size":s,"x":x,"y":y,"w":round(max(text_w(l,kind,s) for l in lines),1),
                   "h":lh*len(lines),"safe":safe,"wrapped_lines":lines})
    return y+lh*len(lines)

src_svg=open(os.path.join(ROOT,"logo-source.svg")).read()
bimi_svg=open(os.path.join(ROOT,"bimi-source.svg")).read()
path_d=re.search(r'<path d="([^"]+)"',src_svg).group(1)

def main():
    if os.path.isdir(OUT): shutil.rmtree(OUT)
    os.makedirs(OUT)
    # truth graph first (canonical), then read back
    spec=os.path.join(ROOT,"rout-spec"); os.makedirs(spec,exist_ok=True)
    with open(os.path.join(spec,"truth-graph.json"),"w") as f: json.dump(TRUTH,f,indent=1,ensure_ascii=False)
    truth=json.load(open(os.path.join(spec,"truth-graph.json")))
    assert truth["org_id"]=="https://rout.be/#org"
    counts={}
    previews=[]  # (product,lang,page,rel_og,rel_sq,hash)
    for prod in truth["products"]:
        pid,dom=prod["id"],prod["domain"]; acc=rgb(prod["accent"]); accd=rgb(prod["accent_dark"])
        base=f"{dom}/assets"
        # ---- ICON MATRIX ----
        adaptive=(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2048 2048" role="img" aria-label="ROUT">'
          f'<title>ROUT</title><style>path{{fill:{prod["accent"]}}}'
          f'@media (prefers-color-scheme:dark){{path{{fill:{prod["accent_dark"]}}}}}</style>'
          f'<path d="{path_d}"/></svg>\n')
        w(f"{base}/icon.svg",adaptive)
        w(f"{base}/icon-monochrome.svg",
          f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2048 2048"><title>ROUT</title><path fill="#000000" d="{path_d}"/></svg>\n')
        # favicon.ico 16/24/32/48 transparent, optically thickened
        ico=rabbit_img(48,INK,0.92,thicken=True)
        buf=io.BytesIO(); ico.save(buf,"ICO",sizes=[(16,16),(24,24),(32,32),(48,48)])
        w(f"{base}/favicon.ico",buf.getvalue())
        w(f"{base}/favicon-16.png",png_bytes(rabbit_img(16,INK,0.95,thicken=True)))
        for s in (48,96,192):  # Google SERP square raster, solid paper
            w(f"{base}/google-favicon-{s}.png",png_bytes(solid(s,PAPER,acc if pid!="rout" else INK,0.8)))
        w(f"{base}/apple-touch-icon.png",png_bytes(solid(180,PAPER,INK,0.72)))  # solid, no alpha corners
        for s in (192,512):
            w(f"{base}/icon-any-{s}.png",png_bytes(rabbit_img(s,INK,0.78)))               # transparent
            w(f"{base}/icon-maskable-{s}.png",png_bytes(solid(s,PAPER,INK,0.50)))          # solid, safe circle
            w(f"{base}/icon-monochrome-{s}.png",png_bytes(rabbit_img(s,(0,0,0),0.78)))
        # Windows unplated variants
        w(f"{base}/icon-unplated-256.png",png_bytes(rabbit_img(256,INK,0.85)))
        w(f"{base}/icon-lightunplated-256.png",png_bytes(rabbit_img(256,(255,255,255),0.85)))
        # press kit
        for name,col in [("color",prod["accent"]),("black","#000000"),("white","#FFFFFF")]:
            w(f"{base}/presskit/rout-logo-{name}.svg",
              f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2048 2048"><title>ROUT</title><path fill="{col}" d="{path_d}"/></svg>\n')
            w(f"{base}/presskit/rout-logo-{name}-1024.png",png_bytes(rabbit_img(1024,rgb(col),0.9)))
        # BIMI tiny-ps (real rabbit, product title)
        b=re.sub(r"<title>[^<]*</title>",f"<title>ROUT {pid}</title>",bimi_svg)
        w(f"{base}/bimi.svg",b)
        manifest={"name":f"ROUT {pid}","short_name":"ROUT","start_url":"/","display":"standalone",
          "background_color":"#F5F2EB","theme_color":prod["accent"],"lang":"en",
          "icons":[
           {"src":"/assets/icon-any-192.png","sizes":"192x192","type":"image/png","purpose":"any"},
           {"src":"/assets/icon-any-512.png","sizes":"512x512","type":"image/png","purpose":"any"},
           {"src":"/assets/icon-maskable-192.png","sizes":"192x192","type":"image/png","purpose":"maskable"},
           {"src":"/assets/icon-maskable-512.png","sizes":"512x512","type":"image/png","purpose":"maskable"},
           {"src":"/assets/icon-monochrome-192.png","sizes":"192x192","type":"image/png","purpose":"monochrome"},
           {"src":"/assets/icon.svg","sizes":"any","type":"image/svg+xml","purpose":"any"}]}
        w(f"{dom}/manifest.webmanifest",json.dumps(manifest,indent=1))
        # ---- brand-facts + oembed base + head snippet + chrome css ----
        facts={"@id":truth["org_id"],"domain":dom,"definition":prod["definition"],"not":prod["not"],
               "accent":prod["accent"],"languages":LANGS,"tracking":"none","cookies":"none",
               "attribution":"ROUT / Delplanche","rfc":truth["rfc_facts"],"sameAs":truth["same_as"]}
        w(f"{dom}/.well-known/brand-facts.json",json.dumps(facts,indent=1,ensure_ascii=False))
        head=f"""<!-- {dom} discovery head (generated from truth-graph.json) -->
<link rel="icon" href="/assets/icon.svg" type="image/svg+xml">
<link rel="icon" href="/assets/favicon.ico" sizes="32x32">
<link rel="apple-touch-icon" href="/assets/apple-touch-icon.png">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#F5F2EB">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0B0C0D">
<meta property="og:site_name" content="ROUT">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:label1" content="Product"><meta name="twitter:data1" content="{dom}">
<meta name="twitter:label2" content="Tracking"><meta name="twitter:data2" content="none">
<meta name="fediverse:creator" content="@rout@rout.be">
<meta name="robots" content="max-image-preview:large">
<link rel="me" href="https://rout.be/">
<!-- per-page: og:image 1200x630 PNG, og:image:width/height, twitter:image,
     link rel=alternate type=application/json+oembed, link rel=alternate type=text/markdown -->
"""
        w(f"{dom}/head-snippet.html",head)
        css=f"""/* {dom} archival chrome - 0px radius, generated */
:root{{color-scheme:light dark;--accent:{prod['accent']};--accent-dark:{prod['accent_dark']}}}
html{{scrollbar-gutter:stable;scrollbar-width:thin;scrollbar-color:{prod['accent']} #F5F2EB;overscroll-behavior:none}}
@media(prefers-color-scheme:dark){{html{{scrollbar-color:{prod['accent_dark']} #0B0C0D}}}}
::-webkit-scrollbar{{width:10px;height:10px}}::-webkit-scrollbar-thumb{{background:{prod['accent']};border-radius:0}}
::-webkit-scrollbar-track{{background:#F5F2EB}}
::selection{{background:{prod['accent']};color:#F5F2EB}}::target-text{{background:{prod['accent']};color:#F5F2EB}}
*{{accent-color:{prod['accent']};caret-color:{prod['accent']}}}
:focus-visible{{outline:2px solid {prod['accent']};outline-offset:2px;border-radius:0}}
input[type=range]{{accent-color:{prod['accent']};min-height:44px}}
input[type=range]::-webkit-slider-thumb{{-webkit-appearance:none;width:44px;height:44px;border-radius:0;background:{prod['accent']}}}
input[type=range]::-moz-range-thumb{{width:44px;height:44px;border-radius:0;background:{prod['accent']};border:0}}
@media(forced-colors:active){{*{{forced-color-adjust:auto}}:focus-visible{{outline:2px solid Highlight}}}}
@supports(animation-timeline:scroll()){{.read-progress{{position:fixed;inset:0 auto auto 0;height:3px;background:{prod['accent']};
 transform-origin:0 50%;animation:rp linear;animation-timeline:scroll()}}@keyframes rp{{from{{transform:scaleX(0)}}to{{transform:scaleX(1)}}}}}}
@media(prefers-reduced-motion:reduce){{.read-progress{{animation:none}}}}
"""
        w(f"{dom}/assets/chrome.css",css)
        # ---- PREVIEWS per page x lang ----
        for lang in LANGS:
            for page in prod["pages"]:
                title=PAGE_TITLES[page][lang]
                for (W,H,tag) in [(1200,630,"og"),(1200,1200,"square")]:
                    ctx=f"{dom}/{lang}-{page}-{tag}"
                    safe=[64,64,W-64,H-64]; inner_w=W-160  # text zone x=80..W-80
                    img=Image.new("RGB",(W,H),PAPER); d=ImageDraw.Draw(img)
                    d.rectangle([0,0,8,H],fill=acc)                      # 8px brand band
                    for x in range(0,W,100): d.line([x,0,x,H],fill=GRID,width=1)
                    for y in range(0,H,100): d.line([0,y,W,y],fill=GRID,width=1)
                    d.rectangle([48,48,W-48,H-48],outline=INK,width=2)
                    rb=rabbit_img(150,INK,0.95); img.paste(rb,(80,80),rb)
                    wm=prod["wordmark"]; x=260
                    # wordmark as one fitted unit, segments keep their colours
                    wm_text="".join(wm); wm_size=64
                    while wm_size>20 and text_w(wm_text,"serif",wm_size)>W-80-260: wm_size-=1
                    for seg,col in [(wm[0],INK),(wm[1],acc),(wm[2],GREY)]:
                        if not seg: continue
                        draw_fitted(d,ctx,"wordmark",seg,"serif",wm_size,x,105,
                                    W-80-x,col,safe,min_size=wm_size)
                        x+=text_w(seg,"serif",wm_size)
                    draw_fitted(d,ctx,"title",title,"serif",84 if tag=="og" else 96,
                                80,270 if tag=="og" else 330,inner_w,INK,safe)
                    # full definition, wrapped - never sliced (was [:72] overflow)
                    draw_wrapped(d,ctx,"definition",prod["definition"],"sans",28,
                                 80,392 if tag=="og" else 500,inner_w,GREY,safe,
                                 line_h=37,max_lines=3)
                    draw_fitted(d,ctx,"footer",
                                f"{dom}  //  {lang.upper()}  //  ROUT / Delplanche  //  0 tracking",
                                "mono",26,80,H-110,inner_w,acc,safe)
                    data=png_bytes(img)
                    h=sha(data)[:10]
                    rel=f"{dom}/assets/preview/{lang}-{page}-{tag}-{h}.png"
                    w(rel,data)
                    if tag=="og": previews.append((prod,lang,page,rel,h))
                    else: previews[-1]=previews[-1]+(rel,)
                # oEmbed per page/lang
                og=[p for p in previews if p[0] is prod and p[1]==lang and p[2]==page][-1]
                oe={"version":"1.0","type":"link","provider_name":"ROUT","provider_url":"https://rout.be/",
                    "title":f"{dom} - {title}","author_name":"ROUT / Delplanche",
                    "thumbnail_url":f"https://{dom}/{og[3].split('/',1)[1]}","thumbnail_width":1200,"thumbnail_height":630}
                w(f"{dom}/oembed/{lang}-{page}.json",json.dumps(oe,indent=1))
        counts[dom]={"pages":len(prod["pages"]),"previews":len(prod["pages"])*4*2}
    # neutral zero-leak fallback card
    img=Image.new("RGB",(1200,630),PAPER); d=ImageDraw.Draw(img)
    safe=[64,64,1200-64,630-64]
    d.rectangle([0,0,8,630],fill=INK); rb=rabbit_img(150,INK,0.95); img.paste(rb,(80,80),rb)
    draw_fitted(d,"shared/fallback","wordmark","rout","serif",64,260,105,860,INK,safe)
    draw_fitted(d,"shared/fallback","title","Private or expired","serif",72,80,300,1040,INK,safe)
    draw_fitted(d,"shared/fallback","footer","ROUT / Delplanche // no preview data","mono",26,80,520,1040,GREY,safe)
    w("shared/preview-fallback-1200x630.png",png_bytes(img))
    # ---- DIAGRAMS ----
    diagrams=[
     ("routmail-zero-disk-router","Zero-Disk SMTP Router",
      ["Sender","SMTP edge (RAM)","Policy V2\nEd25519+ML-DSA","OpenPGP in RAM","Own inbox","E2EE ledger\n(receipt only)"]),
     ("routmail-policy-flow","Signed Policy Flow",
      ["Passkey sign","Epoch monotonic","Transparency log","rout-activate","Native-Only Lock"]),
     ("routpost-cid-compiler","CID Anti-Tracking Compiler",
      ["Raw HTML","Strip pixels/utm","CID inline","Edition hash","RFC 8058"]),
     ("rout-identity-graph","Identity Graph",
      ["rout.be/#org","routmail.eu","routpost.eu","docs.rout.be","rout.be/@handle"])]
    diag_files=[]
    for slug,title,boxes in diagrams:
        for (W,H) in [(1600,900),(2400,1350)]:
            s=W/1600; img=Image.new("RGB",(W,H),PAPER); d=ImageDraw.Draw(img)
            for x in range(0,W,int(100*s)): d.line([x,0,x,H],fill=GRID,width=1)
            for y in range(0,H,int(100*s)): d.line([0,y,W,y],fill=GRID,width=1)
            ctx=f"diagram/{slug}-{W}x{H}"; safe=[int(64*s),int(48*s),W-int(64*s),H-int(48*s)]
            draw_fitted(d,ctx,"title",title,"serif",int(56*s),int(80*s),int(60*s),
                        W-int(160*s),INK,safe)
            draw_fitted(d,ctx,"subtitle","ROUT / Delplanche // https://rout.be/#org","mono",
                        int(26*s),int(80*s),int(140*s),W-int(160*s),GREY,safe)
            n=len(boxes); bw=int((W-160*s-(n-1)*40*s)/n); y0=int(360*s); bh=int(220*s)
            for i,b in enumerate(boxes):
                x0=int(80*s+i*(bw+40*s))
                d.rectangle([x0,y0,x0+bw,y0+bh],fill=CARD,outline=INK,width=max(2,int(2*s)))
                # wrap + autofit label inside its own box (was fixed 27px overflow)
                inner=bw-int(32*s); bsafe=[x0+int(8*s),y0+int(8*s),x0+bw-int(8*s),y0+bh-int(8*s)]
                flat=b.replace("\n"," ")
                size=int(27*s)
                while size>int(15*s) and len(wrap_lines(flat,"sansb",size,inner))>4: size-=1
                lines=wrap_lines(flat,"sansb",size,inner)
                lh=int(size*1.35); ty=y0+(bh-lh*len(lines))//2
                for j,line in enumerate(lines):
                    draw_fitted(d,ctx,f"box[{i}]",line,"sansb",size,x0+int(16*s),
                                ty+j*lh,inner,INK,bsafe,min_size=int(15*s),align="center")
                LAYOUT.append({"file":ctx,"label":f"box[{i}]-full","text":flat,
                               "font":FONT_FILES["sansb"],"size":size,"x":x0+int(16*s),
                               "y":ty,"w":inner,"h":lh*len(lines),"safe":bsafe,
                               "wrapped_lines":lines})
                if i<n-1:
                    ax=x0+bw+int(6*s); ay=y0+bh//2
                    d.line([ax,ay,ax+int(28*s),ay],fill=INK,width=max(2,int(3*s)))
                    d.polygon([(ax+int(28*s),ay),(ax+int(16*s),ay-int(8*s)),(ax+int(16*s),ay+int(8*s))],fill=INK)
            data=png_bytes(img,iptc=True)
            rel=f"diagrams/{slug}-{W}x{H}.png"; w(rel,data); diag_files.append((slug,title,rel))
            buf=io.BytesIO(); img.save(buf,"WEBP",quality=88,method=4)
            w(f"diagrams/{slug}-{W}x{H}.webp",buf.getvalue())
    # C2PA prepared (signing BLOCKED: no cert/tool)
    w("diagrams/c2pa-manifest-template.json",json.dumps({
      "claim_generator":"ROUT discovery factory","assertions":[
       {"label":"c2pa.actions","data":{"actions":[{"action":"c2pa.created"}]}},
       {"label":"stds.schema-org.CreativeWork","data":{"author":[{"@id":"https://rout.be/#org"}]}}],
      "signing":"BLOCKED: no C2PA signing certificate/tool in sandbox; template only"},indent=1))
    # ---- image sitemap + ImageObject ----
    urls=[]
    for prod,lang,page,og,h,sq in previews:
        loc=f"https://{prod['domain']}/" + ("" if lang=="en" else lang+"/") + ("" if page=="index" else page+".html")
        urls.append((loc,f"https://{prod['domain']}/{og.split('/',1)[1]}",f"{prod['domain']} {PAGE_TITLES[page][lang]}"))
    for slug,title,rel in diag_files:
        if "1600" in rel: urls.append(("https://docs.rout.be/protocols.html",f"https://docs.rout.be/{rel}",title))
    sm=['<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">']
    for loc,imgurl,cap in urls:
        sm.append(f"<url><loc>{loc}</loc><image:image><image:loc>{imgurl}</image:loc>"
                  f"<image:caption>{cap}</image:caption></image:image></url>")
    sm.append("</urlset>"); w("image-sitemap.xml","\n".join(sm)+"\n")
    io_objs=[{"@context":"https://schema.org","@type":"ImageObject","contentUrl":u[1],"caption":u[2],
              "creator":{"@id":"https://rout.be/#org"},"creditText":"ROUT / Delplanche",
              "license":"https://rout.be/#org","width":1200,"height":630} for u in urls]
    w("image-objects.jsonld",json.dumps(io_objs,indent=1))
    # ---- Caddy fragment: md negotiation, CORP, Link ----
    w("rout-ops/caddy-discovery.fragment","""# Discovery: markdown negotiation + preview CORP (generated)
@mdroot {
  header Accept *text/markdown*
  path / /nl/ /fr/ /de/
}
handle @mdroot {
  header Vary Accept
  header Content-Type "text/markdown; charset=utf-8"
  rewrite * {path}index.md
  file_server
}
@md {
  header Accept *text/markdown*
  path *.html
}
handle @md {
  header Vary Accept
  header Content-Type "text/markdown; charset=utf-8"
  uri strip_suffix .html
  rewrite * {uri}.md
  file_server
}
@preview path /assets/preview/* /assets/og-* /assets/bimi.svg /assets/favicon* /assets/apple-touch-icon.png /.well-known/*
header @preview Cross-Origin-Resource-Policy cross-origin
header /* Cross-Origin-Resource-Policy same-origin
# HTML also carries <link rel=alternate type=text/markdown> per page.
""")
    # ---- DNS fragments ----
    for prod in truth["products"]:
        dom=prod["domain"]
        if dom=="docs.rout.be": continue
        zone=f"""; {dom} discovery DNS fragment - DECLARATIVE ONLY, no live apply
; RFC 9460 HTTPS/SVCB (ECH preparation: ech= added only with real ECHConfig)
{dom}. 300 IN HTTPS 1 . alpn="h3,h2" ipv4hint="REPLACE_EDGE_V4" ipv6hint="REPLACE_EDGE_V6"
www.{dom}. 300 IN HTTPS 1 . alpn="h3,h2"
; OPENPGPKEY RFC 7929 slot (hash of local-part, key published at Fase 0)
; <sha256-localpart>._openpgpkey.{dom}. 300 IN OPENPGPKEY <base64-key-pending-fase0>
; WKD: https://openpgpkey.{dom}/.well-known/openpgpkey/ (static, noindex)
; Bluesky atproto slot (fill only with real DID)
; _atproto.{dom}. 300 IN TXT "did=did:plc:PENDING"
; Search verification slots (cookie-less, fill with real tokens only)
; {dom}. 300 IN TXT "google-site-verification=PENDING"
; {dom}. 300 IN TXT "msvalidate.01=PENDING"
"""
        w(f"rout-ops/dns/{dom}.zone.fragment",zone)
    w("rout-ops/dns/rel-me-and-wkd.md",
      "# rel=me / WKD\nrel=me links in head-snippet.html per domain.\n"
      "WKD static tree: /.well-known/openpgpkey/hu/<hash> + policy file, X-Robots-Tag noindex.\n"
      "Keys published only after Fase 0; no placeholder keys served.\n")
    # ---- MCP manifest (docs) ----
    w("docs.rout.be/.well-known/mcp-manifest.json",json.dumps({
      "name":"ROUT protocols (read-only)","version":"0.1.0","org":"https://rout.be/#org",
      "resources":[{"uri":"https://docs.rout.be/protocols.md","type":"text/markdown"},
                   {"uri":"https://docs.rout.be/.well-known/brand-facts.json","type":"application/json"}],
      "tools":[],"auth":"none","tracking":"none",
      "note":"Specification only; no live MCP server claimed."},indent=1))
    # ---- AI citation benchmark: 100 questions, 25/lang ----
    topics=[("What is {d}?", "definition"),("Is {d} a mailbox?","not"),("Does {d} track users?","tracking"),
            ("Who publishes {d}?","attribution"),("Which languages does {d} support?","languages")]
    bench=[]
    for lang in LANGS:
        for i in range(25):
            prod=truth["products"][i%4]; q,kind=topics[i%5]
            bench.append({"id":f"{lang}-{i+1:02d}","lang":lang,"domain":prod["domain"],
                          "question":q.format(d=prod["domain"]),"expected_fact":prod.get(kind,truth.get(kind,"")),
                          "source":f"https://{prod['domain']}/.well-known/brand-facts.json"})
    w("qa/ai-citation-benchmark-100.json",json.dumps(bench,indent=1,ensure_ascii=False))
    # ADR doc
    with open(os.path.join(ROOT,"ADR-DISCOVERY-001.md"),"w") as f:
        f.write("# ADR-DISCOVERY-001 - Discoverability, Preview & Identity OS\n\n"
          "One truth graph (rout-spec/truth-graph.json, org https://rout.be/#org) generates icons, "
          "previews, diagrams, brand-facts, oEmbed, image sitemap and chrome CSS for rout.be, "
          "routmail.eu, routpost.eu, docs.rout.be. Zero tracking/cookies/IP-logging. "
          "Index governance in truth graph. AVIF and C2PA signing BLOCKED in sandbox "
          "(no encoder/certificate); WebP+PNG and C2PA template shipped. "
          "DNS fragments declarative only; no live apply. Stand-by after delivery until Fase 0.\n")
    # text-layout manifest for the bounding-box validator
    w("qa/text-layout.json",json.dumps(
      {"schema":"rout-text-layout/1","entries":LAYOUT},indent=1,ensure_ascii=False))
    # manifest of dist
    entries=[]
    for dp,_,fns in os.walk(OUT):
        for fn in sorted(fns):
            p=os.path.join(dp,fn); rel=os.path.relpath(p,OUT)
            entries.append((rel,os.path.getsize(p),sha(open(p,'rb').read())))
    with open(os.path.join(OUT,"MANIFEST.sha256"),"w") as f:
        for rel,size,h in sorted(entries): f.write(f"{h}  {size}  {rel}\n")
    print(json.dumps({"files":len(entries),"previews":len(previews)*2,"counts":counts,
                      "diagrams":len(diag_files)*2,"benchmark":len(bench)},indent=1))
if __name__=="__main__": main()
