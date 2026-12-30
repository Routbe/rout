// Headless Chromium screenshots: home/architecture/security/inspector/legal/404
// x desktop1440/mobile390 x light/dark + OG + print PDF. ROUT / Delplanche.
// Serve dist first: python3 -m http.server 8791 --directory dist/routmail-eu
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync, copyFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "..", "dist", "routmail-eu");
const OUT = join(HERE, "..", "screenshots");
const CHROME = join(homedir(), ".cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell");
const PORT = 9341;
const proc = spawn(CHROME, [`--remote-debugging-port=${PORT}`,"--no-sandbox","--disable-gpu","--hide-scrollbars","--user-data-dir=/tmp/launch-gate-chrome2","about:blank"],{stdio:"ignore"});
const sleep = ms => new Promise(r=>setTimeout(r,ms));
let targets;
for (let i=0;i<120;i++){ try{ targets=await (await fetch(`http://127.0.0.1:${PORT}/json`)).json(); break;}catch{ await sleep(500);} }
const ws = new WebSocket(targets.find(t=>t.type==="page").webSocketDebuggerUrl);
await new Promise(r=>ws.addEventListener("open",r,{once:true}));
let id=0; const pending=new Map();
ws.addEventListener("message",e=>{const m=JSON.parse(e.data); if(m.id&&pending.has(m.id)){pending.get(m.id)(m);pending.delete(m.id);}});
const send=(method,params={})=>new Promise(res=>{const i=++id;pending.set(i,res);ws.send(JSON.stringify({id:i,method,params}));});
await send("Page.enable"); await send("Runtime.enable");
await send("Page.addScriptToEvaluateOnNewDocument",{source:
 "window.__cls=0;try{new PerformanceObserver(l=>{for(const e of l.getEntries())if(!e.hadRecentInput)window.__cls+=e.value;}).observe({type:'layout-shift',buffered:true});}catch(e){}"});
mkdirSync(OUT,{recursive:true});
const PAGES=[["home","index.html"],["architecture","architecture.html"],["security","security.html"],
             ["inspector","inspector.html"],["legal","legal.html"],["404","404.html"]];
const MEASURE=`(()=>{const de=document.documentElement;const cs=getComputedStyle(document.body);
 const h1=document.querySelector("h1");const hs=h1?getComputedStyle(h1):null;
 return{overflowX:de.scrollWidth>de.clientWidth,scrollW:de.scrollWidth,clientW:de.clientWidth,
 bg:cs.backgroundColor,fg:cs.color,title:document.title,cls:window.__cls??null,
 h1Font:hs?hs.fontFamily:null,h1Tracking:hs?hs.letterSpacing:null}})()`;
const results=[];
for(const [name,rel] of PAGES) for(const [vp,w,h] of [["desktop1440",1440,900],["mobile390",390,844]])
 for(const scheme of ["light","dark"]){
  await send("Emulation.setDeviceMetricsOverride",{width:w,height:h,deviceScaleFactor:2,mobile:vp==="mobile390"});
  await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-color-scheme",value:scheme}]});
  await send("Page.navigate",{url:"http://127.0.0.1:8791/"+rel}); await sleep(900);
  await send("Runtime.evaluate",{expression:"document.fonts.ready.then(()=>1)",awaitPromise:true,returnByValue:true});
  await sleep(250);
  const ev=await send("Runtime.evaluate",{expression:MEASURE,returnByValue:true});
  const shot=await send("Page.captureScreenshot",{format:"png"});
  const file=`${name}-${vp}-${scheme}.png`;
  writeFileSync(join(OUT,file),Buffer.from(shot.result.data,"base64"));
  results.push({page:name,viewport:vp,scheme,file,...ev.result.result.value});
  console.log(name,vp,scheme,JSON.stringify(ev.result.result.value));
 }
// inspector WASM interaction proof: all 5 scenarios + ledger + CRLF check
await send("Emulation.setDeviceMetricsOverride",{width:1440,height:900,deviceScaleFactor:1,mobile:false});
await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-color-scheme",value:"light"}]});
await send("Page.navigate",{url:"http://127.0.0.1:8791/inspector.html"}); await sleep(900);
const inter=await send("Runtime.evaluate",{returnByValue:true,awaitPromise:true,expression:`(async()=>{
 const out=[];
 for(const b of document.querySelectorAll("[data-scenario]")){
   b.click(); await new Promise(r=>setTimeout(r,450));
   out.push(document.getElementById("scenario-result").textContent);}
 const ledger=document.getElementById("ledger-ciphertext-len").textContent;
 document.getElementById("ledger-toggle").click();
 const deviceVisible=getComputedStyle(document.querySelector(".view-device")).display;
 document.getElementById("headers").value="Subject: x\\n\\nInjected: y\\r\\n\\r\\n";
 document.getElementById("check").click();
 await new Promise(r=>setTimeout(r,600));
 return {scenarios:out,ledgerCiphertextLen:ledger,deviceViewDisplay:deviceVisible,
         crlf:document.getElementById("result").textContent};})()`});
console.log("INSPECTOR-WASM",JSON.stringify(inter.result.result.value,null,1));
results.push({inspector_wasm:inter.result.result.value});
// print preview PDF (architecture, print media)
await send("Page.navigate",{url:"http://127.0.0.1:8791/architecture.html"}); await sleep(800);
const pdf=await send("Page.printToPDF",{printBackground:false,paperWidth:8.27,paperHeight:11.69});
writeFileSync(join(OUT,"architecture-print.pdf"),Buffer.from(pdf.result.data,"base64"));
console.log("PRINT-PDF architecture-print.pdf bytes",Buffer.from(pdf.result.data,"base64").length);
results.push({print_pdf:"architecture-print.pdf",bytes:Buffer.from(pdf.result.data,"base64").length});
copyFileSync(join(DIST,"assets","og-1200x630.png"),join(OUT,"og-1200x630.png"));
writeFileSync(join(OUT,"measurements.json"),JSON.stringify(results,null,1));
ws.close(); proc.kill();
