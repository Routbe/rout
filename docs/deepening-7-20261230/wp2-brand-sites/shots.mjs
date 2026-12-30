// Headless Chromium (CDP, node built-in WebSocket) screenshots + measurements.
// ROUT / Delplanche. No npm deps.
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const CHROME = join(homedir(), ".cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell");
const PORT = 9333;
const proc = spawn(CHROME, [`--remote-debugging-port=${PORT}`, "--no-sandbox",
  "--disable-gpu", "--hide-scrollbars", "--user-data-dir=/tmp/rout-deep7-chrome", "about:blank"], { stdio: "ignore" });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let targets;
for (let i = 0; i < 120; i++) {
  try { targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json(); break; }
  catch { await sleep(500); }
}
const ws = new WebSocket(targets.find(t => t.type === "page").webSocketDebuggerUrl);
await new Promise(r => ws.addEventListener("open", r, { once: true }));
let id = 0; const pending = new Map();
ws.addEventListener("message", e => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
});
const send = (method, params = {}) => new Promise(res => {
  const i = ++id; pending.set(i, res);
  ws.send(JSON.stringify({ id: i, method, params }));
});
await send("Page.enable"); await send("Runtime.enable");
mkdirSync(join(HERE, "screenshots"), { recursive: true });

const PAGES = [
  ["mail-index", "sites/routmail-eu/en/index.html"],
  ["mail-inspector", "sites/routmail-eu/en/inspector.html"],
  ["post-index", "sites/routpost-eu/en/index.html"],
  ["post-inspector", "sites/routpost-eu/en/inspector.html"],
];
const MEASURE = `(() => {
  const de = document.documentElement;
  const cls = performance.getEntriesByType("layout-shift")
    .filter(e => !e.hadRecentInput).reduce((a, e) => a + e.value, 0);
  const cs = getComputedStyle(document.body);
  const link = document.querySelector("a");
  const targets = [...document.querySelectorAll("button")]
    .map(b => Math.round(b.getBoundingClientRect().height));
  return { overflowX: de.scrollWidth > de.clientWidth,
    scrollW: de.scrollWidth, clientW: de.clientWidth,
    cls: Math.round(cls * 10000) / 10000,
    bg: cs.backgroundColor, fg: cs.color,
    link: link ? getComputedStyle(link).color : null,
    minButtonH: targets.length ? Math.min(...targets) : null,
    title: document.title };
})()`;
const results = [];
for (const [name, rel] of PAGES) {
  for (const [vp, w, h] of [["desktop1440", 1440, 900], ["mobile390", 390, 844]]) {
    for (const scheme of ["light", "dark"]) {
      await send("Emulation.setDeviceMetricsOverride",
        { width: w, height: h, deviceScaleFactor: 1, mobile: vp === "mobile390" });
      await send("Emulation.setEmulatedMedia",
        { features: [{ name: "prefers-color-scheme", value: scheme }] });
      await send("Page.navigate", { url: "file://" + join(HERE, rel) });
      await sleep(700);
      const ev = await send("Runtime.evaluate", { expression: MEASURE, returnByValue: true });
      const shot = await send("Page.captureScreenshot", { format: "png" });
      const file = `screenshots/${name}-${vp}-${scheme}.png`;
      writeFileSync(join(HERE, file), Buffer.from(shot.result.data, "base64"));
      results.push({ page: name, viewport: vp, scheme, file, ...ev.result.result.value });
      console.log(name, vp, scheme, JSON.stringify(ev.result.result.value));
    }
  }
}
// interaction proof: scenario 5 + server view + ledger toggle
await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
await send("Page.navigate", { url: "file://" + join(HERE, "sites/routmail-eu/en/inspector.html") });
await sleep(500);
const interact = await send("Runtime.evaluate", { returnByValue: true, expression: `(() => {
  document.querySelector('[data-scenario="4"]').click();
  document.getElementById("next").click();
  document.getElementById("server-view").click();
  return { status: document.getElementById("status").textContent,
    plainHidden: document.getElementById("zk-plain-row").hidden,
    hash: document.getElementById("zk-hash").textContent,
    stepsOn: document.querySelectorAll(".step.on").length };
})()` });
console.log("INTERACT mail-inspector", JSON.stringify(interact.result.result.value));
await sleep(300);
const hash2 = await send("Runtime.evaluate", { returnByValue: true,
  expression: `document.getElementById("zk-hash").textContent` });
console.log("HASH", hash2.result.result.value);
const shot2 = await send("Page.captureScreenshot", { format: "png" });
writeFileSync(join(HERE, "screenshots/mail-inspector-scenario5-server-view.png"),
  Buffer.from(shot2.result.data, "base64"));
await send("Page.navigate", { url: "file://" + join(HERE, "sites/routmail-eu/en/ledger.html") });
await sleep(400);
const ledger = await send("Runtime.evaluate", { returnByValue: true, expression: `(() => {
  const b = document.getElementById("ledger-toggle"); b.click();
  return { expanded: b.getAttribute("aria-expanded"),
    detailHidden: document.getElementById("ledger-detail").hidden };
})()` });
console.log("INTERACT ledger", JSON.stringify(ledger.result.result.value));
results.push({ interaction: interact.result.result.value, hash: hash2.result.result.value,
               ledger: ledger.result.result.value });
writeFileSync(join(HERE, "screenshots/measurements.json"), JSON.stringify(results, null, 1));
ws.close(); proc.kill();
