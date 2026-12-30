#!/usr/bin/env python3
"""WP2 isolated sites: real logo in header, Live Packet / ZK Inspector
(vanilla JS, 5 scenarios per product) + ledger toggle. ROUT / Delplanche.
Copies 48h wp2 routmail/routpost sites into ./sites, never edits the bundle.
All other pages stay 0-JS; inspector + ledger pages carry inline vanilla JS
only (0 external requests, CSP meta, progressive enhancement).
"""
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = Path.home() / "workspace/rout-48h-20261229/wp2-spec-web/sites"
DST = HERE / "sites"
if DST.exists():
    shutil.rmtree(DST)
for site in ("routmail-eu", "routpost-eu"):
    shutil.copytree(SRC / site, DST / site)
    assets = DST / site / "assets"
    assets.mkdir()
    shutil.copy2(HERE / "brand/rout-logo-web.svg", assets / "rout-logo.svg")
    shutil.copy2(HERE / "brand" / ("rout-mail.svg" if site == "routmail-eu" else "rout-post.svg"),
                 assets / "bimi.svg")
    # header: real logo before brand wordmark, every language page
    for page in (DST / site).rglob("*.html"):
        depth = len(page.relative_to(DST / site).parts) - 1
        rel = "../" * depth + "assets/rout-logo.svg"
        html = page.read_text()
        html = html.replace(
            '<span class="brand">',
            f'<img src="{rel}" alt="" width="28" height="28" '
            f'style="width:28px;height:28px;vertical-align:-6px"> <span class="brand">', 1)
        dark = "#E04F45" if site == "routmail-eu" else "#8FB0E8"
        html = html.replace("</style>", "@media(prefers-color-scheme:dark){header img{filter:invert(1)}}</style>", 1)
        html = html.replace("@media(prefers-color-scheme:dark){",
                            "@media(prefers-color-scheme:dark){:root{--accent:" + dark + "}", 1)
        page.write_text(html)

CSS = """
:root{--accent:ACCENT}*{border-radius:0;box-sizing:border-box}
body{margin:0;background:#F5F2EB;color:#121314;font-family:system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-variant-numeric:tabular-nums slashed-zero;font-feature-settings:"tnum" 1,"zero" 1;line-height:1.55}
header,main,footer{max-width:68ch;margin:0 auto;padding:24px}
header{border-bottom:1px solid currentColor;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
footer{border-top:1px solid currentColor;font-size:13px}
h1{font-family:Georgia,'Times New Roman',Times,serif;font-size:40px;line-height:1.08;margin:16px 0}
h2{font-family:Georgia,'Times New Roman',Times,serif;font-size:28px;line-height:1.08}
.brand,.mono{font-family:ui-monospace,'SF Mono',Menlo,Consolas,'Liberation Mono',monospace;letter-spacing:.08em}
a{color:var(--accent)}button{min-height:44px;padding:8px 16px;background:#FCFBF8;color:#121314;border:1px solid #121314;font:inherit;cursor:pointer}
button[aria-pressed="true"]{background:#121314;color:#F5F2EB}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.panel{border:1px solid currentColor;padding:16px;margin:16px 0;background:#FCFBF8}
.step{border-left:3px solid #5E5B54;padding:8px 16px;margin:8px 0;opacity:.55}
.step.on{border-left-color:var(--accent);opacity:1}
.step b{font-family:ui-monospace,Menlo,Consolas,monospace}
code{overflow-wrap:anywhere}
@media(prefers-color-scheme:dark){:root{--accent:DARKACCENT}body{background:#0B0C0D;color:#F5F2EB}.panel,button{background:#0B0C0D;color:#F5F2EB;border-color:#F5F2EB}button[aria-pressed="true"]{background:#F5F2EB;color:#0B0C0D}.step{border-left-color:#B8B2A6}}
@media(prefers-color-scheme:dark){header img{filter:invert(1)}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"""

JS = """
"use strict";
const SCENARIOS=__SCENARIOS__;
let cur=0,step=0,timer=null;
const $=id=>document.getElementById(id);
function render(){
  const s=SCENARIOS[cur];
  document.querySelectorAll("[data-scenario]").forEach((b,i)=>b.setAttribute("aria-pressed",String(i===cur)));
  $("packet").innerHTML=s.steps.map((st,i)=>
    `<div class="step${i<=step?" on":""}"><b>${i+1}. ${st[0]}</b><br>${st[1]}<br><code>${st[2]}</code></div>`).join("");
  $("status").textContent=`Scenario ${cur+1}/5: ${s.name} — step ${step+1} of ${s.steps.length}. ${s.verdict}`;
  $("zk-plain").textContent=s.zk[0];$("zk-server").textContent=s.zk[1];$("zk-proof").textContent=s.zk[2];
}
async function digest(text){
  if(!crypto||!crypto.subtle)return "WebCrypto unavailable — hash not computed (fail closed)";
  const h=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(text));
  return [...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,"0")).join("");
}
document.querySelectorAll("[data-scenario]").forEach(b=>b.addEventListener("click",()=>{
  cur=Number(b.dataset.scenario);step=0;stop();render();
  digest(SCENARIOS[cur].zk[0]).then(h=>{$("zk-hash").textContent="SHA-256(plaintext) = "+h;});
}));
function stop(){if(timer){clearInterval(timer);timer=null;$("play").textContent="Play packet";}}
$("next").addEventListener("click",()=>{step=Math.min(step+1,SCENARIOS[cur].steps.length-1);render();});
$("reset").addEventListener("click",()=>{step=0;stop();render();});
$("play").addEventListener("click",()=>{
  if(timer){stop();return;}
  const reduced=matchMedia("(prefers-reduced-motion: reduce)").matches;
  if(reduced){step=SCENARIOS[cur].steps.length-1;render();return;}
  $("play").textContent="Pause";
  timer=setInterval(()=>{if(step>=SCENARIOS[cur].steps.length-1){stop();return;}step++;render();},900);
});
$("server-view").addEventListener("click",e=>{
  const on=e.currentTarget.getAttribute("aria-pressed")!=="true";
  e.currentTarget.setAttribute("aria-pressed",String(on));
  $("zk-plain-row").hidden=on;
  $("status").textContent=on?"Server view: plaintext hidden — only envelope and commitment leave the device."
                             :"Device view: plaintext visible locally only.";
});
render();digest(SCENARIOS[0].zk[0]).then(h=>{$("zk-hash").textContent="SHA-256(plaintext) = "+h;});
"""

MAIL = [
 ("Passkey sign-in", "No password crosses the wire.",
  [["Browser","WebAuthn ceremony starts on id.rout.be","rpId=rout.be · userVerification=required"],
   ["Device","Private key signs the challenge locally","ES256/EdDSA · key never exported"],
   ["Server","Signature verified against stored public key","challenge single-use · 300 s window"],
   ["Session","__Host- cookie, SameSite=Strict","0 shared cookie with mail/post"]],
  ["handle + passkey assertion (device only)","public key id + signature + challenge","server stores no password, no private key"]),
 ("Magic link", "Token exists once, hashed at rest.",
  [["Request","Address submitted, response is always identical","no account enumeration"],
   ["Mail","Link sent without tracking pixel or list headers","token in URL fragment path, single use"],
   ["Redeem","Token hashed and compared, then burned","SHA-256 at rest · expiry enforced"],
   ["Session","Redeem on a clean non-admin test address","admin redeem refused by design"]],
  ["raw token (mailbox only)","SHA-256(token) + expiry","a database leak yields no usable link"]),
 ("Handle tombstone", "A released handle is never recycled.",
  [["Release","Owner releases the handle","signed, passkey-confirmed"],
   ["Tombstone","Handle enters the eternal tombstone set","append-only · hash-chained"],
   ["Re-register","Any later claim is refused","tombstone check before creation"],
   ["Mail","Old address can never reach a new owner","misdelivery to a stranger impossible"]],
  ["released handle (owner device)","tombstone commitment in ledger","proof the handle stays dead forever"]),
 ("DMARC + BIMI", "The rabbit in the inbox is earned, not claimed.",
  [["DNS","DMARC p=reject, strict alignment","SPF -all · DKIM aligned"],
   ["Logo","SVG Tiny PS served over HTTPS","RFC 9495 · no script, no external refs"],
   ["VMC","Verified Mark Certificate where required","trademark checked by the CA"],
   ["Inbox","Mailbox provider shows the mark only on pass","fail = no logo, mail rejected"]],
  ["brand mark + trademark evidence","DMARC reports (aggregate only)","logo display proves authentication passed"]),
 ("Sealed envelope (ZK)", "Server routes ciphertext it cannot open.",
  [["Device","Plaintext sealed to the recipient device key","RVE1 envelope · padded bucket"],
   ["Server","Envelope stored and routed as opaque bytes","no key, no plaintext, no length leak"],
   ["Ledger","Commitment over ciphertext appended","hash chain · externally witnessed"],
   ["Recipient","Only the recipient device opens it","wrong key = authentication failure"]],
  ["message plaintext (sender device)","RVE1 ciphertext + commitment","commitment binds ciphertext without revealing it"]),
]

POST = [
 ("Signed opt-in", "Consent is a signed record, not a checkbox memory.",
  [["Form","Subscriber submits address on the publisher origin","double opt-in mail sent"],
   ["Confirm","Confirmation link clicked once","token hashed at rest · single use"],
   ["Record","Consent record signed and timestamped","who · when · what list · proof"],
   ["Send","Only confirmed records are mailable","unconfirmed = never sent"]],
  ["subscriber address (publisher form)","signed consent record + hash","consent provable to the subscriber and a regulator"]),
 ("CID anti-tracking", "Images cannot phone home per reader.",
  [["Compose","Remote images replaced by content IDs","cid: parts inside the message"],
   ["Send","No per-recipient image URL exists","0 tracking pixels · 0 open beacons"],
   ["Open","Client renders embedded parts locally","no request leaves the device"],
   ["Measure","Only aggregate, delayed counts","no per-person open graph"]],
  ["reader open event (device only)","aggregate count, delayed","publisher learns totals, never who opened"]),
 ("RFC 8058 unsubscribe", "One click, no login, no dark pattern.",
  [["Header","List-Unsubscribe-Post one-click advertised","RFC 8058 · HTTPS endpoint"],
   ["Click","Mailbox provider POSTs the unsubscribe","no page visit · no password"],
   ["Suppress","Address suppressed immediately","suppression before next send"],
   ["Confirm","No re-subscribe without new signed opt-in","suppression is sticky"]],
  ["unsubscribe intent (mailbox provider)","suppression record + timestamp","exit is as easy as entry, by protocol"]),
 ("Breaker < 0.08%", "A bad list stops itself before it burns the domain.",
  [["Send","Complaint and bounce rates measured per campaign","rolling window · per list"],
   ["Threshold","Rate approaches 0.08% complaints","warning to publisher"],
   ["Breaker","Sending halts automatically at the limit","fail closed · no manual override queue"],
   ["Resume","Only after list hygiene is proven","suppression + re-confirmation"]],
  ["per-recipient complaint (provider report)","aggregate rate + breaker state","domain reputation protected by construction"]),
 ("Sealed campaign (ZK)", "The platform sends what it cannot read per reader.",
  [["Device","Campaign sealed per recipient device key","RVE1 envelope · padded bucket"],
   ["Server","Opaque envelopes queued and routed","no plaintext list at rest"],
   ["Ledger","Commitment over each envelope appended","hash chain · externally witnessed"],
   ["Recipient","Only the recipient device opens it","forwarding leaks nothing to the platform"]],
  ["campaign plaintext (publisher device)","RVE1 ciphertext + commitment","commitment binds content without revealing it"]),
]

import json
def inspector(site, brand, accent, scenarios, domain):
    buttons = "".join(
        f'<button type="button" data-scenario="{i}" aria-pressed="{"true" if i==0 else "false"}">{i+1}. {s[0]}</button> '
        for i, s in enumerate(scenarios))
    noscript = "".join(
        f"<h3>{i+1}. {s[0]}</h3><p>{s[1]}</p><ol>"
        + "".join(f"<li><b>{st[0]}</b> — {st[1]} <code>{st[2]}</code></li>" for st in s[2])
        + "</ol>" for i, s in enumerate(scenarios))
    js = JS.replace("__SCENARIOS__", json.dumps(
        [{"name": s[0], "verdict": s[1], "steps": s[2], "zk": s[3]} for s in scenarios]))
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'">
<title>Live Packet / ZK Inspector — {brand}</title>
<meta name="description" content="Interactive packet walkthrough for {brand}: five scenarios, what the device sees, what the server sees, and the proof that separates them. Simulation with real SHA-256 in your browser; no data leaves this page.">
<link rel="canonical" href="https://{domain}/en/inspector.html">
<style>{CSS.replace('ACCENT', accent).replace('DARKACCENT', '#E04F45' if accent == '#B3261E' else '#8FB0E8')}</style>
</head>
<body>
<header><img src="../assets/rout-logo.svg" alt="" width="28" height="28" style="width:28px;height:28px"> <span class="brand">{brand}</span>
<nav><a href="./">Home</a> <a href="inspector.html" aria-current="page">Inspector</a></nav></header>
<main>
<h1>Live Packet / ZK Inspector</h1>
<p>Five scenarios. Step through each packet, then flip to the server view:
what disappears is exactly what the server never receives. This page is a
simulation — the SHA-256 below is computed for real in your browser, and
nothing you do here leaves the page (0 external requests, 0 cookies).</p>
<div role="group" aria-label="Scenario">{buttons}</div>
<p><button type="button" id="play">Play packet</button>
<button type="button" id="next">Next step</button>
<button type="button" id="reset">Reset</button>
<button type="button" id="server-view" aria-pressed="false">Server view</button></p>
<p id="status" role="status" aria-live="polite"></p>
<section class="panel" aria-label="Live packet"><h2>Live packet</h2><div id="packet"></div></section>
<section class="panel" aria-label="ZK inspector"><h2>ZK inspector</h2>
<p id="zk-plain-row"><b>Device only:</b> <span id="zk-plain"></span></p>
<p><b>Server sees:</b> <span id="zk-server"></span></p>
<p><b>Proof:</b> <span id="zk-proof"></span></p>
<p><code id="zk-hash">SHA-256 computing…</code></p></section>
<noscript>{noscript}</noscript>
</main>
<footer>ROUT / Delplanche · rout-spec v0.1.0 · simulation · 0 cookies · 0 external requests · inline vanilla JS on this page only</footer>
<script>{js}</script>
</body>
</html>
"""
    (DST / site / "en/inspector.html").write_text(html)
    # link from en index nav + fix 0-JS claim scope there
    idx = DST / site / "en/index.html"
    h = idx.read_text()
    h = h.replace("</nav>", ' <a href="inspector.html">Inspector</a></nav>', 1)
    h = h.replace("0 cookies, 0 JavaScript, 0 external requests",
                  "0 cookies, 0 external requests; JavaScript only as inline vanilla JS on the Inspector page")
    h = h.replace("0 cookies · 0 JavaScript · 0 external requests",
                  "0 cookies · 0 external requests · JS only on Inspector")
    idx.write_text(h)

inspector("routmail-eu", "ROUT // MAIL", "#B3261E", MAIL, "routmail.eu")
inspector("routpost-eu", "ROUT // POST", "#1B365D", POST, "routpost.eu")

# ledger toggle (mail ledger page; post has no ledger page -> breaker page)
LEDGER_JS = """
"use strict";
const b=document.getElementById("ledger-toggle"),d=document.getElementById("ledger-detail");
if(b&&d){b.hidden=false;b.addEventListener("click",()=>{
  const open=d.hidden;d.hidden=!open;b.setAttribute("aria-expanded",String(open));
  b.textContent=open?"Hide ledger detail":"Show ledger detail";});}
"""
for site, page in (("routmail-eu", "en/ledger.html"), ("routpost-eu", "en/breaker.html")):
    p = DST / site / page
    h = p.read_text()
    detail = ('<p><button type="button" id="ledger-toggle" aria-expanded="false" '
              'aria-controls="ledger-detail" hidden>Show ledger detail</button></p>'
              '<div id="ledger-detail" hidden><p class="mono">entry format: '
              'seq · prev-hash · commitment · witness signature — append-only, '
              'hash-chained, externally witnessed. A rewritten entry breaks every '
              'later hash.</p></div>'
              '<noscript><p class="mono">entry format: seq · prev-hash · commitment · '
              'witness signature — append-only, hash-chained, externally witnessed.</p></noscript>')
    h = h.replace("</main>", detail + "</main>", 1)
    h = h.replace("</body>", f"<script>{LEDGER_JS}</script></body>", 1)
    h = h.replace("0 cookies · 0 JavaScript · 0 external requests",
                  "0 cookies · 0 external requests · inline toggle JS on this page only")
    p.write_text(h)
print("sites built:", sorted(str(p.relative_to(DST)) for p in DST.rglob("inspector.html")))
