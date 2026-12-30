"use strict";
// Inspector progressive enhancement. Same-origin WASM only (SRI-checked fetch);
// no data leaves the device. Policy verdicts, CRLF mask, PADME bucket and the
// reverse-alias HMAC are computed by the Rust kernel; this file only renders.
const L={en:{clean:"No CRLF smuggling shape found (mask 0).",bits:{1:"bare LF",2:"bare CR",4:"folded header line (obs-fold)",8:"NUL/control byte",16:"header line without colon",32:"line over 998 octets"},fail:"WebAssembly unavailable — the printed verdicts below still apply.",bucket:"PADME bucket",live:"WASM verdict",reasons:{0:"accepted",1:"pinning mismatch",2:"default-deny",3:"bare-LF smuggling 5.5.2",4:"reverse-alias derived"},match:"matches the printed HMAC"},
nl:{clean:"Geen CRLF-smuggling-vorm gevonden (mask 0).",bits:{1:"kale LF",2:"kale CR",4:"gevouwen headerregel (obs-fold)",8:"NUL/controlebyte",16:"headerregel zonder dubbele punt",32:"regel langer dan 998 bytes"},fail:"WebAssembly niet beschikbaar — de gedrukte verdicts hieronder gelden nog.",bucket:"PADME-bucket",live:"WASM-verdict",reasons:{0:"geaccepteerd",1:"pinning-mismatch",2:"default-deny",3:"kale-LF-smuggling 5.5.2",4:"reverse-alias afgeleid"},match:"komt overeen met de gedrukte HMAC"},
fr:{clean:"Aucune forme de contrebande CRLF trouvée (masque 0).",bits:{1:"LF seul",2:"CR seul",4:"ligne d'en-tête pliée (obs-fold)",8:"octet NUL/de contrôle",16:"ligne d'en-tête sans deux-points",32:"ligne de plus de 998 octets"},fail:"WebAssembly indisponible — les verdicts imprimés ci-dessous s'appliquent encore.",bucket:"bucket PADME",live:"Verdict WASM",reasons:{0:"accepté",1:"pinning incompatible",2:"default-deny",3:"contrebande LF seul 5.5.2",4:"alias inverse dérivé"},match:"correspond au HMAC imprimé"},
de:{clean:"Keine CRLF-Smuggling-Form gefunden (Maske 0).",bits:{1:"nacktes LF",2:"nacktes CR",4:"gefaltete Header-Zeile (obs-fold)",8:"NUL-/Steuerbyte",16:"Header-Zeile ohne Doppelpunkt",32:"Zeile über 998 Oktetts"},fail:"WebAssembly nicht verfügbar — die gedruckten Urteile unten gelten weiterhin.",bucket:"PADME-Bucket",live:"WASM-Urteil",reasons:{0:"akzeptiert",1:"Pinning-Mismatch",2:"Default-Deny",3:"Nacktes-LF-Smuggling 5.5.2",4:"Reverse-Alias abgeleitet"},match:"stimmt mit dem gedruckten HMAC überein"}};
const t=L[document.documentElement.lang]||L.en;
let ex=null;
async function load(){if(ex)return ex;
 const src=document.currentScript?document.currentScript.src:location.href;
 const wasmUrl=new URL("inspector.wasm",src);
 const r=await fetch(wasmUrl,{integrity:"sha384-kB1OAcnisUb/YB+Na77VUWJvuCwPC9//9KwLiUJ7ZQYkZZUG7D78FRLIRZZyp8Qp"});if(!r.ok)throw new Error(r.status);
 const {instance}=await WebAssembly.instantiate(await r.arrayBuffer(),{});
 ex=instance.exports;return ex;}
function aliasHex(x){const n=x.reverse_alias_hmac();
 return new TextDecoder().decode(new Uint8Array(x.memory.buffer,x.out_ptr(),n));}
document.querySelectorAll("[data-scenario]").forEach(btn=>{
 btn.addEventListener("click",async()=>{
  document.querySelectorAll("[data-scenario]").forEach(b=>b.setAttribute("aria-pressed",String(b===btn)));
  const out=document.getElementById("scenario-result");out.textContent="…";
  try{const x=await load();const id=Number(btn.dataset.scenario);
   const packed=x.scenario_eval(id);
   const smtp=packed&0xffff,reason=(packed>>16)&0xff,mask=(packed>>24)&0xff;
   let msg=t.live+": "+smtp+" · "+(t.reasons[reason]||reason)+" · CRLF mask "+mask;
   if(id===4){const hex=aliasHex(x);msg+=" · HMAC "+hex+" ("+t.match+": "+String(hex==="a99a9654b9e5fd90e515d6c8d4dcd5db48ec6622de403a1516cc74a2f5287985")+")";}
   out.textContent=msg;
   out.className="verdict "+(smtp===250?"pass":"fail");
  }catch(e){out.textContent=t.fail;}});});
const ledgerLen=document.getElementById("ledger-ciphertext-len");
if(ledgerLen){load().then(x=>{
 ledgerLen.textContent=String(x.ledger_ciphertext_len(Number(ledgerLen.dataset.plaintext)));
}).catch(()=>{});}
document.getElementById("check").addEventListener("click",async()=>{
 const out=document.getElementById("result");out.textContent="…";
 try{const x=await load();
  const bytes=new TextEncoder().encode(document.getElementById("headers").value);
  const n=Math.min(bytes.length,x.buf_cap());
  new Uint8Array(x.memory.buffer).set(bytes.subarray(0,n),x.buf_ptr());
  const mask=x.check_crlf(n);
  const size=parseInt(document.getElementById("size").value,10)||bytes.length;
  const found=Object.keys(t.bits).filter(b=>mask&Number(b)).map(b=>t.bits[b]);
  out.textContent=(mask===0?t.clean:"mask "+mask+": "+found.join(", "))+" · "+t.bucket+"("+size+") = "+x.padme_bucket(size);
 }catch(e){out.textContent=t.fail;}});
