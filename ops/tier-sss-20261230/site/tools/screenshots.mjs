// Tier-SSS screenshots + CLS-0 gate. ROUT / Delplanche.
// Headless Chromium via CDP; serves dist/routmail-eu on 127.0.0.1:8793.
// --gate: exit 1 if any CLS != 0 or overflowX. Also drives the PQ demo
// (keygen->encrypt->decrypt->tamper) and records the verdict text.
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync, existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "..", "dist", "routmail-eu");
const OUT = join(HERE, "..", "screenshots");
const GATE = process.argv.includes("--gate");
const CHROME = process.env.CHROME || join(homedir(),
  ".cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell");
if (!existsSync(CHROME)) { console.error("BLOCKED: chromium not found at " + CHROME); process.exit(2); }
const server = spawn("python3", ["-m", "http.server", "8793", "--bind", "127.0.0.1", "--directory", DIST],
  { stdio: "ignore" });
const PORT = 9347;
const proc = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${PORT}`, "--no-sandbox", "--disable-gpu",
  "--hide-scrollbars", "--user-data-dir=/tmp/tier-sss-chrome", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let targets;
for (let i = 0; i < 120; i++) {
  try { targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json(); break; }
  catch { await sleep(500); }
}
const ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let id = 0; const pending = new Map();
ws.addEventListener("message", (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
});
const send = (method, params = {}) => new Promise((res) => {
  const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params }));
});
const evalJs = async (expression) => {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  return r.result?.result?.value;
};
await send("Page.enable"); await send("Runtime.enable");
await send("Page.addScriptToEvaluateOnNewDocument", { source:
  "window.__cls=0;try{new PerformanceObserver(l=>{for(const e of l.getEntries())if(!e.hadRecentInput)window.__cls+=e.value;}).observe({type:'layout-shift',buffered:true});}catch(e){}" });
mkdirSync(OUT, { recursive: true });
const PAGES = [["home","index.html"],["architecture","architecture.html"],["security","security.html"],
  ["compare","compare.html"],["inspector","inspector.html"],["legal","legal.html"],["404","404.html"],
  ["nl-home","nl/index.html"],["nl-compare","nl/compare.html"]];
const results = [];
for (const [name, rel] of PAGES)
  for (const [vp, w, h] of [["desktop1440",1440,900],["mobile390",390,844]])
    for (const scheme of ["light","dark"]) {
      await send("Emulation.setDeviceMetricsOverride",
        { width: w, height: h, deviceScaleFactor: 2, mobile: vp === "mobile390" });
      await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
      await send("Page.navigate", { url: "http://127.0.0.1:8793/" + rel });
      await sleep(450);
      await evalJs("document.fonts.ready.then(()=>1)");
      await evalJs(`(()=>{const t=document.querySelector('[data-theme-toggle]');
        const want=${scheme === "dark"}; if(t&&t.checked!==want)t.click();
        return document.documentElement.dataset.theme})()`);
      await sleep(250);
      const m = await evalJs(`(()=>{const de=document.documentElement;const cs=getComputedStyle(document.body);
        return{overflowX:de.scrollWidth>de.clientWidth,scrollW:de.scrollWidth,clientW:de.clientWidth,
        bg:cs.backgroundColor,title:document.title,cls:window.__cls??null,
        theme:document.documentElement.dataset.theme||"light"}})()`);
      const shot = await send("Page.captureScreenshot", { format: "png" });
      const file = `${name}-${vp}-${scheme}.png`;
      writeFileSync(join(OUT, file), Buffer.from(shot.result.data, "base64"));
      results.push({ page: name, rel, vp, scheme, file, ...m });
      console.log(file, "cls=" + m.cls, "overflowX=" + m.overflowX, "bg=" + m.bg, "theme=" + m.theme);
    }
// PQ demo drive: keygen -> encrypt -> decrypt -> tamper, desktop light
await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false });
await send("Page.navigate", { url: "http://127.0.0.1:8793/inspector.html" });
await sleep(700);
await evalJs("(()=>{const t=document.querySelector('[data-theme-toggle]');if(t&&t.checked)t.click();return 1})()");
const demo = await evalJs(`(async()=>{const q=s=>document.querySelector(s);const wait=ms=>new Promise(r=>setTimeout(r,ms));
  q('[data-btn="keygen"]').click(); await wait(1500);
  const afterKey=q('[data-out]').textContent;
  q('[data-btn="encrypt"]').click(); await wait(800);
  const afterEnc=q('[data-out]').textContent;
  q('[data-btn="decrypt"]').click(); await wait(500);
  const afterDec=q('[data-out]').textContent;
  q('[data-btn="tamper"]').click(); await wait(500);
  const afterTamper=q('[data-out]').textContent;
  return {afterKey,afterEnc,afterDec,afterTamper,meta:q('[data-meta]').textContent,cls:window.__cls};})()`);
console.log("PQ DEMO", JSON.stringify(demo, null, 1));
const shot = await send("Page.captureScreenshot", { format: "png" });
writeFileSync(join(OUT, "inspector-pq-demo-desktop1440-light.png"), Buffer.from(shot.result.data, "base64"));
writeFileSync(join(OUT, "measurements.json"), JSON.stringify({ results, demo }, null, 1) + "\n");
const maxCls = Math.max(...results.map((r) => r.cls ?? 0));
const overflows = results.filter((r) => r.overflowX).length;
console.log(`screenshots=${results.length + 1} maxCLS=${maxCls} overflowX=${overflows} demoCls=${demo.cls}`);
ws.close(); proc.kill(); server.kill();
if (GATE && (maxCls !== 0 || overflows > 0)) { console.error("CLS GATE FAIL"); process.exit(1); }
if (!demo.afterDec.includes("decrypted") || !demo.afterTamper.includes("tamper test")) {
  console.error("PQ DEMO FAIL"); process.exit(1);
}
console.log("CLS-0 GATE PASS, PQ DEMO PASS");
