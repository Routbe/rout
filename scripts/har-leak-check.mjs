#!/usr/bin/env node
/**
 * HAR / network leak gate for fragment-key ("encrypted") pages.
 *
 * A unique canary key is placed in the URL fragment of every page that
 * reads key material from location.hash:
 *   1. /sign/<id>#k=<canary>            (ROUT Sign document key)
 *   2. /w/<slug>/ask#token=<canary>     (workspace-ask reply token)
 *   3. /studio/workspaces/claim#rvh1_<vault>_<canary>
 *                                       (zero-knowledge handoff secret;
 *                                        unauthenticated here, so this leg
 *                                        proves the sign-in redirect and
 *                                        page load never carry the secret)
 *
 * Playwright records a real HAR per page. The gate fails if a canary
 * appears in any request URL (incl. query string), request/response
 * header (incl. Referer), request body, console message, page error,
 * localStorage, Performance entries (navigation/resource/mark/measure
 * names), IndexedDB (database/store names, keys and values, incl.
 * byte-array values), CacheStorage (cache names, request URLs,
 * response headers and bodies), history.state, or window.name.
 * Every surface scanner is first proven against a planted canary in
 * a throwaway context, so a scanner that cannot read a surface
 * fails instead of passing it. sessionStorage fails on every page,
 * /sign included: the redirect-hop shim (src/lib/fragment-hop.ts)
 * stashes the fragment one-shot, the clean route removeItem()s it
 * immediately into memory, and /sign re-stashes only on an explicit
 * sign-in click — never on page load.
 * The redirect-hop itself is asserted per leg from the HAR: the
 * first document for the fragment path is the shim (no rout-hop
 * marker, Referrer-Policy: no-referrer, zero /assets/ requests
 * before the clean document — 0 app bundle on the landing), the
 * second document is the clean ?rout-hop=1 URL, history grows by
 * exactly the initial navigation (location.replace, no extra
 * entry), the PerformanceNavigationTiming entry is fragment-free,
 * and the final URL carries neither canary nor hop marker.
 *
 * Authenticated vault leg: when HAR_VAULT_STORAGE_STATE (Playwright
 * storageState of the seeded fixture member) and HAR_VAULT_CLAIM_CODE
 * (the seeded rvh1_ handoff code whose secret part is the canary
 * carrier) are set, the claim page also runs authenticated and the
 * full decrypt flow is HAR-scanned. CI seeds that fixture per run
 * (compile-time fenced, src/lib/ci-har-fixture.server.ts) and passes
 * --require-authenticated-vault, so a missing fixture fails the gate
 * there instead of degrading to a note. Without the flag and the
 * fixture (local runs) the leg is reported as not run, never passed.
 * The leg asserts the decrypted workspace summary actually renders:
 * a sign-in redirect or a failed open can never read as a pass.
 * Adversarial API negatives then replay the real claim code
 * unauthenticated, with a wrong session token (another tenant),
 * with a tampered secret (wrong claim proof) and against another
 * vault id: the summary must never render, the page must settle on
 * an alert or the sign-in route (a blank crash is not a pass), and
 * every canary surface above must stay clean.
 *
 * The HAR files themselves are scanned and deleted in-process: a HAR
 * of a fragment-key page must never become a CI artifact.
 *
 * Usage: node scripts/har-leak-check.mjs --url http://127.0.0.1:3000
 * Chrome: $CHROME_BIN, else google-chrome on PATH. playwright-core is
 * resolved from worker/ (already a locked dependency there); no new
 * root dependency is introduced for this gate.
 */
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const base = (urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:3000").replace(/\/$/, "");
const requireVaultFixture = args.includes("--require-authenticated-vault");
const chromeBin = process.env.CHROME_BIN || "google-chrome";

const requireFromWorker = createRequire(new URL("../worker/package.json", import.meta.url));
const { chromium } = requireFromWorker("playwright-core");

// 43-char base64url, the exact shape every fragment parser expects.
const canary = () => randomBytes(32).toString("base64url");
const failures = [];
const notes = [];
function check(name, ok, detail = "") {
  notes.push(`${ok ? "ok" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
}

/** Count canary hits in one HAR entry's wire-visible fields. */
function harEntryHits(entry, needle) {
  const fields = [
    entry.request?.url ?? "",
    entry.request?.postData?.text ?? "",
    ...(entry.request?.headers ?? []).map((h) => `${h.name}: ${h.value}`),
    ...(entry.response?.headers ?? []).map((h) => `${h.name}: ${h.value}`),
    ...(entry.request?.queryString ?? []).map((q) => `${q.name}=${q.value}`),
  ];
  return fields.filter((f) => f.includes(needle)).length;
}

/**
 * Runs inside the page (Playwright serialises it; no closures).
 * Returns every same-origin surface a fragment secret could be
 * stashed in, as searchable text, plus per-surface read errors.
 * A surface that cannot be read is an error, never an empty pass.
 * Caps fail closed: truncated text is reported as an error because
 * the unscanned tail could hold the canary.
 */
async function collectCanarySurfaces() {
  const out = {
    performance: "", indexedDB: "", cacheStorage: "", historyState: "",
    windowName: "", localStorage: "", sessionStorage: "",
    counts: { performanceEntries: 0, indexedDbDatabases: 0, cacheNames: 0, historyLength: 0 },
    // Entry shapes only (type, fragment present, name length): the
    // canary itself is never passed into the page to classify a hit.
    performanceEntryKinds: [],
    errors: [],
  };
  const CAP = 8_000_000;
  const decoder = new TextDecoder("utf-8", { fatal: false });
  async function ser(value, depth = 0, seen = new Set()) {
    if (value === null || value === undefined) return String(value);
    if (typeof value === "string") return value;
    if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") return String(value);
    if (value instanceof ArrayBuffer) return decoder.decode(value);
    if (ArrayBuffer.isView(value)) return decoder.decode(value);
    if (typeof Blob !== "undefined" && value instanceof Blob) return await value.text();
    if (value instanceof Date) return value.toISOString();
    if (typeof CryptoKey !== "undefined" && value instanceof CryptoKey) {
      // Non-extractable by construction; name/algorithm only. A
      // secret imported as a key is not text and cannot be scanned
      // here — that residual is named in HAR-LEAK-CHECK.md.
      return `[CryptoKey ${value.type} ${value.algorithm?.name ?? ""}]`;
    }
    if (depth >= 8) return "[depth-cap]";
    if (typeof value === "object") {
      if (seen.has(value)) return "[cycle]";
      seen.add(value);
      try {
        if (value instanceof Map) {
          const parts = [];
          for (const [k, v] of value) parts.push(`${await ser(k, depth + 1, seen)}=${await ser(v, depth + 1, seen)}`);
          return parts.join("\n");
        }
        if (value instanceof Set) {
          const parts = [];
          for (const v of value) parts.push(await ser(v, depth + 1, seen));
          return parts.join("\n");
        }
        if (Array.isArray(value)) {
          const parts = [];
          for (const v of value) parts.push(await ser(v, depth + 1, seen));
          return parts.join("\n");
        }
        const parts = [];
        for (const k of Object.keys(value)) parts.push(`${k}=${await ser(value[k], depth + 1, seen)}`);
        return parts.join("\n");
      } finally {
        seen.delete(value);
      }
    }
    return String(value);
  }
  const cap = (name, text) => {
    if (text.length > CAP) out.errors.push(`${name}: truncated at ${CAP} chars, tail unscanned`);
    return text.slice(0, CAP);
  };
  try {
    const entries = performance.getEntries();
    out.counts.performanceEntries = entries.length;
    out.performanceEntryKinds = entries.map(
      (e) => `${e.entryType}:${e.name.includes("#") ? "hash" : "nohash"}:${e.name.length}`);
    out.performance = cap("performance", entries
      .map((e) => `${e.entryType} ${e.name} ${e.initiatorType ?? ""}`)
      .join("\n"));
  } catch (e) { out.errors.push(`performance: ${e?.name ?? "error"}`); }
  try { out.counts.historyLength = history.length; } catch { /* counted below */ }
  try { out.historyState = cap("historyState", await ser(history.state)); }
  catch (e) { out.errors.push(`historyState: ${e?.name ?? "error"}`); }
  try { out.windowName = String(window.name ?? ""); }
  catch (e) { out.errors.push(`windowName: ${e?.name ?? "error"}`); }
  for (const [name, store] of [["localStorage", localStorage], ["sessionStorage", sessionStorage]]) {
    try {
      const dump = {};
      for (const k of Object.keys(store)) dump[k] = store.getItem(k);
      out[name] = cap(name, await ser(dump));
    } catch (e) { out.errors.push(`${name}: ${e?.name ?? "error"}`); }
  }
  try {
    if (!indexedDB.databases) throw new Error("indexedDB.databases unavailable");
    const dbs = await indexedDB.databases();
    out.counts.indexedDbDatabases = dbs.length;
    const parts = [];
    for (const info of dbs) {
      if (!info.name) continue;
      parts.push(`db:${info.name}`);
      const db = await new Promise((resolve, reject) => {
        const req = indexedDB.open(info.name, info.version);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
        req.onblocked = () => reject(new Error("indexedDB open blocked"));
      });
      try {
        for (const storeName of db.objectStoreNames) {
          parts.push(`store:${storeName}`);
          const { keys, values } = await new Promise((resolve, reject) => {
            const tx = db.transaction(storeName, "readonly");
            const store = tx.objectStore(storeName);
            const kReq = store.getAllKeys();
            const vReq = store.getAll();
            tx.oncomplete = () => resolve({ keys: kReq.result, values: vReq.result });
            tx.onerror = () => reject(tx.error);
            tx.onabort = () => reject(tx.error ?? new Error("indexedDB tx aborted"));
          });
          parts.push(await ser(keys));
          parts.push(await ser(values));
        }
      } finally { db.close(); }
    }
    out.indexedDB = cap("indexedDB", parts.join("\n"));
  } catch (e) { out.errors.push(`indexedDB: ${e?.name ?? e?.message ?? "error"}`); }
  try {
    if (typeof caches === "undefined") throw new Error("CacheStorage unavailable");
    const names = await caches.keys();
    out.counts.cacheNames = names.length;
    const parts = [];
    for (const name of names) {
      parts.push(`cache:${name}`);
      const cache = await caches.open(name);
      for (const request of await cache.keys()) {
        parts.push(request.url);
        const response = await cache.match(request);
        if (!response) continue;
        for (const [k, v] of response.headers) parts.push(`${k}: ${v}`);
        const text = await response.clone().text();
        if (text.length > 1_000_000) out.errors.push(`cacheStorage: response truncated ${request.url.slice(0, 80)}`);
        parts.push(text.slice(0, 1_000_000));
      }
    }
    out.cacheStorage = cap("cacheStorage", parts.join("\n"));
  } catch (e) { out.errors.push(`cacheStorage: ${e?.name ?? e?.message ?? "error"}`); }
  return out;
}

const SURFACES = [
  ["performance", "Performance entries"],
  ["indexedDB", "IndexedDB"],
  ["cacheStorage", "CacheStorage"],
  ["historyState", "history.state"],
  ["windowName", "window.name"],
];

/** Assert every extended surface is readable and canary-free. */
function checkSurfaces(label, surfaces, needles) {
  check(`${label}: canary surfaces readable`, surfaces.errors.length === 0,
    surfaces.errors.join("; ") ||
      `perf=${surfaces.counts.performanceEntries} idb=${surfaces.counts.indexedDbDatabases} caches=${surfaces.counts.cacheNames}`);
  check(`${label}: Performance entries captured`, surfaces.counts.performanceEntries > 0,
    `${surfaces.counts.performanceEntries} entries`);
  const navKinds = (surfaces.performanceEntryKinds ?? []).filter((k) => k.startsWith("navigation:"));
  check(`${label}: PerformanceNavigationTiming entry fragment-free`,
    navKinds.length > 0 && navKinds.every((k) => k.startsWith("navigation:nohash:")),
    navKinds.join(",") || "(no navigation entry)");
  for (const [key, human] of SURFACES) {
    const hits = needles.filter((n) => n && surfaces[key].includes(n)).length;
    const kinds = key === "performance" && hits > 0
      ? ` entry-kinds=${(surfaces.performanceEntryKinds ?? []).join(",")}` : "";
    check(`${label}: 0 canary in ${human}`, hits === 0, `${hits} hits${kinds}`);
  }
}

/**
 * Redirect-hop evidence from the HAR of one leg: shim document first
 * (no marker, no-referrer, no app bundle before the clean document),
 * clean document second, and no extra history entry for the hop.
 */
function checkHopEvidence(label, entries, pathname, initialHistory, finalHistory) {
  const docs = entries
    .map((e, i) => ({ e, i, url: new URL(e.request?.url ?? "http://invalid/") }))
    .filter((d) => d.url.pathname === pathname);
  const shim = docs.find((d) => d.url.searchParams.get("rout-hop") !== "1");
  const clean = docs.find((d) => d.url.searchParams.get("rout-hop") === "1");
  check(`${label}: landing shim served before clean document`,
    Boolean(shim && clean && shim.i < clean.i),
    `docs=${docs.map((d) => d.url.search || "(none)").join(",")}`);
  const referrerPolicy = (shim?.e.response?.headers ?? [])
    .find((h) => h.name.toLowerCase() === "referrer-policy")?.value ?? "";
  check(`${label}: shim Referrer-Policy no-referrer`, referrerPolicy === "no-referrer", referrerPolicy || "(absent)");
  const assetsBeforeClean = clean
    ? entries.slice(0, clean.i).filter((e) => (e.request?.url ?? "").includes("/assets/")).length
    : -1;
  check(`${label}: 0 app bundle before clean document (shim only)`,
    assetsBeforeClean === 0, `${assetsBeforeClean} asset requests`);
  check(`${label}: no extra history entry for the hop`,
    finalHistory <= initialHistory + 1, `history ${initialHistory} -> ${finalHistory}`);
}

// Negative control first: a scanner that cannot find a planted canary
// proves nothing. Fail before launching a browser if it is blind.
{
  const planted = canary();
  const synthetic = {
    request: {
      url: `http://example.invalid/x?k=${planted}`,
      headers: [{ name: "referer", value: `http://example.invalid/#${planted}` }],
      postData: { text: planted },
      queryString: [{ name: "k", value: planted }],
    },
    response: { headers: [] },
  };
  check("scanner negative control (planted canary found)", harEntryHits(synthetic, planted) >= 4);
  check("scanner negative control (clean entry)", harEntryHits({ request: { url: "http://example.invalid/", headers: [] }, response: { headers: [] } }, planted) === 0);
}

const pages = [
  {
    name: "sign",
    pathname: "/sign/00000000-0000-4000-8000-000000000000",
    url: (c) => `${base}/sign/00000000-0000-4000-8000-000000000000#k=${c}`,
    expectUrlClean: true,
  },
  {
    name: "workspace-ask",
    pathname: "/w/har-leak-probe/ask",
    url: (c) => `${base}/w/har-leak-probe/ask#token=${c}`,
    expectUrlClean: true,
  },
  {
    name: "vault-claim-redirect",
    pathname: "/studio/workspaces/claim",
    url: (c) => `${base}/studio/workspaces/claim#rvh1_${"0".repeat(32)}_${c}`,
    expectUrlClean: true,
  },
];

const browser = await chromium.launch({
  executablePath: chromeBin,
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
});
try {
  // Planted-canary control for every extended surface, in a
  // throwaway context on the real origin: each scanner must find
  // the plant (incl. as IndexedDB bytes and a CacheStorage body)
  // before any clean result below means anything.
  {
    const planted = canary();
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto(`${base}/login`, { waitUntil: "domcontentloaded", timeout: 60_000 }).catch(() => {});
    // Let the app settle (router redirects replace history.state)
    // before planting, or the plant races the redirect and the
    // control reads a state the app legitimately overwrote.
    await page.waitForLoadState("networkidle", { timeout: 30_000 }).catch(() => {});
    await page.waitForTimeout(1_000);
    const plantedOk = await page.evaluate(async (plant) => {
      performance.mark(plant);
      history.replaceState({ plant }, "", location.pathname);
      window.name = plant;
      localStorage.setItem("har-canary-control", plant);
      sessionStorage.setItem("har-canary-control", plant);
      await new Promise((resolve, reject) => {
        const req = indexedDB.open("rout-har-canary-control", 1);
        req.onupgradeneeded = () => req.result.createObjectStore("s");
        req.onerror = () => reject(req.error);
        req.onsuccess = () => {
          const db = req.result;
          const tx = db.transaction("s", "readwrite");
          tx.objectStore("s").put(plant, plant);
          tx.objectStore("s").put(new TextEncoder().encode(plant), "bytes");
          tx.oncomplete = () => { db.close(); resolve(true); };
          tx.onerror = () => reject(tx.error);
        };
      });
      const cache = await caches.open("rout-har-canary-control");
      await cache.put(new Request(`${location.origin}/__har_canary_control__`), new Response(plant));
      return true;
    }, planted).catch(() => false);
    check("surface negative control: plant written", plantedOk);
    // Re-plant the two surfaces a router navigation can overwrite,
    // immediately before reading them back.
    await page.evaluate((plant) => {
      history.replaceState({ plant }, "", location.pathname);
      window.name = plant;
    }, planted).catch(() => {});
    const surfaces = await page.evaluate(collectCanarySurfaces)
      .catch((e) => ({ errors: [String(e?.name ?? "evaluate failed")], counts: {}, performanceEntryKinds: [], performance: "", indexedDB: "", cacheStorage: "", historyState: "", windowName: "", localStorage: "", sessionStorage: "" }));
    check("surface negative control: surfaces readable", surfaces.errors.length === 0, surfaces.errors.join("; "));
    for (const [key, human] of [...SURFACES, ["localStorage", "localStorage"], ["sessionStorage", "sessionStorage"]]) {
      check(`surface negative control: planted canary found in ${human}`, surfaces[key].includes(planted));
    }
    await context.close();
  }
  for (const spec of pages) {
    const secret = canary();
    const harPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "rout-har-")), `${spec.name}.har`);
    const context = await browser.newContext({
      recordHar: { path: harPath, mode: "full", content: "omit" },
    });
    const page = await context.newPage();
    const consoleTexts = [];
    page.on("console", (m) => consoleTexts.push(m.text()));
    page.on("pageerror", (e) => consoleTexts.push(String(e)));
    const initialHistory = await page.evaluate(() => history.length).catch(() => 0);
    let navError = "";
    try {
      await page.goto(spec.url(secret), { waitUntil: "networkidle", timeout: 60_000 });
    } catch (e) {
      navError = e instanceof Error ? e.name : "error";
      await page.waitForTimeout(2_000).catch(() => {});
    }
    const surfaces = await page.evaluate(collectCanarySurfaces)
      .catch((e) => ({ errors: [String(e?.name ?? "evaluate failed")], counts: { performanceEntries: 0, indexedDbDatabases: 0, cacheNames: 0 }, performanceEntryKinds: [], performance: "", indexedDB: "", cacheStorage: "", historyState: "", windowName: "", localStorage: "", sessionStorage: "" }));
    const finalUrl = page.url();
    await context.close(); // flushes the HAR

    const har = JSON.parse(fs.readFileSync(harPath, "utf8"));
    fs.rmSync(path.dirname(harPath), { recursive: true, force: true });
    const entries = har.log?.entries ?? [];
    const wireHits = entries.reduce((n, e) => n + harEntryHits(e, secret), 0);
    const refererHits = entries.filter((e) =>
      (e.request?.headers ?? []).some((h) => h.name.toLowerCase() === "referer" && h.value.includes(secret)),
    ).length;
    const queryHits = entries.filter((e) => (e.request?.url ?? "").includes(secret)).length;
    const consoleHits = consoleTexts.filter((t) => t.includes(secret)).length;
    const localHits = surfaces.localStorage.includes(secret) ? 1 : 0;
    const sessionHits = surfaces.sessionStorage.includes(secret) ? 1 : 0;

    check(`${spec.name}: HAR captured real traffic`, entries.length > 0, `${entries.length} entries${navError ? `, nav ${navError}` : ""}`);
    check(`${spec.name}: 0 canary in request URLs/query`, queryHits === 0, `${queryHits} hits`);
    check(`${spec.name}: 0 canary in Referer`, refererHits === 0, `${refererHits} hits`);
    check(`${spec.name}: 0 canary on the wire (urls/headers/bodies)`, wireHits === 0, `${wireHits} hits`);
    check(`${spec.name}: 0 canary in console/pageerror`, consoleHits === 0, `${consoleHits} hits`);
    check(`${spec.name}: 0 canary in localStorage`, localHits === 0, `${localHits} hits`);
    check(`${spec.name}: 0 canary in sessionStorage`, sessionHits === 0, `${sessionHits} hits`);
    checkSurfaces(spec.name, surfaces, [secret]);
    checkHopEvidence(spec.name, entries, spec.pathname, initialHistory, surfaces.counts.historyLength);
    const urlClean = !finalUrl.includes(secret) && !finalUrl.includes("rout-hop");
    check(`${spec.name}: fragment stripped from final URL`, urlClean && spec.expectUrlClean);
  }
  const storageState = process.env.HAR_VAULT_STORAGE_STATE;
  const claimCode = process.env.HAR_VAULT_CLAIM_CODE;
  if (storageState && claimCode) {
    // Exact rvh1 shape: the base64url secret may itself contain "_",
    // so splitting on "_" would truncate the canary being scanned for.
    const secret = /^rvh1_[0-9a-f]{32}_([A-Za-z0-9_-]{43})$/.exec(claimCode)?.[1] ?? "";
    check("vault-claim-authenticated: fixture code carries a canary secret", secret.length === 43);
    const harPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "rout-har-")), "vault-claim-authenticated.har");
    const context = await browser.newContext({
      recordHar: { path: harPath, mode: "full", content: "omit" },
      storageState,
    });
    const page = await context.newPage();
    const consoleTexts = [];
    page.on("console", (m) => consoleTexts.push(m.text()));
    page.on("pageerror", (e) => consoleTexts.push(String(e)));
    const initialHistory = await page.evaluate(() => history.length).catch(() => 0);
    await page.goto(`${base}/studio/workspaces/claim#${claimCode}`, { waitUntil: "domcontentloaded", timeout: 60_000 })
      .catch(() => {});
    // Proof the authenticated decrypt really happened: the summary
    // name only renders after the enclave opened the ciphertext.
    // A sign-in redirect, a refused proof or a dead enclave all
    // leave it absent and fail here instead of passing on traffic.
    const summary = await page
      .getByText("CI HAR fixture workspace", { exact: true })
      .waitFor({ state: "visible", timeout: 30_000 })
      .then(() => true)
      .catch(() => false);
    check("vault-claim-authenticated: decrypted workspace summary rendered", summary);
    const surfaces = await page.evaluate(collectCanarySurfaces)
      .catch((e) => ({ errors: [String(e?.name ?? "evaluate failed")], counts: { performanceEntries: 0, indexedDbDatabases: 0, cacheNames: 0 }, performanceEntryKinds: [], performance: "", indexedDB: "", cacheStorage: "", historyState: "", windowName: "", localStorage: "", sessionStorage: "" }));
    const finalUrl = page.url();
    await context.close();
    const har = JSON.parse(fs.readFileSync(harPath, "utf8"));
    fs.rmSync(path.dirname(harPath), { recursive: true, force: true });
    const entries = har.log?.entries ?? [];
    const wireHits = entries.reduce((n, e) => n + harEntryHits(e, secret), 0);
    check("vault-claim-authenticated: HAR captured real traffic", entries.length > 0, `${entries.length} entries`);
    check("vault-claim-authenticated: 0 canary on the wire (urls/headers/bodies)", wireHits === 0, `${wireHits} hits`);
    check("vault-claim-authenticated: 0 canary in console/pageerror",
      consoleTexts.filter((t) => t.includes(secret)).length === 0);
    check("vault-claim-authenticated: 0 canary in localStorage",
      !surfaces.localStorage.includes(secret));
    check("vault-claim-authenticated: 0 canary in sessionStorage",
      !surfaces.sessionStorage.includes(secret));
    checkSurfaces("vault-claim-authenticated", surfaces, [secret]);
    checkHopEvidence("vault-claim-authenticated", entries, "/studio/workspaces/claim",
      initialHistory, surfaces.counts.historyLength);
    check("vault-claim-authenticated: stayed on the claim page (no sign-in redirect)",
      new URL(finalUrl).pathname === "/studio/workspaces/claim", new URL(finalUrl).pathname);
    check("vault-claim-authenticated: fragment stripped from final URL",
      !finalUrl.includes(secret) && !finalUrl.includes("rout-hop"));

    // Adversarial API negatives: the real claim code must not open
    // for anyone but the seeded member with the exact proof, and
    // no attempt may stash the secret in any surface or on the wire.
    const vaultHex = /^rvh1_([0-9a-f]{32})_/.exec(claimCode)?.[1] ?? "";
    const tamperedSecret = (secret[0] === "A" ? "B" : "A") + secret.slice(1);
    let wrongTokenState = null;
    try {
      const parsed = JSON.parse(fs.readFileSync(storageState, "utf8"));
      wrongTokenState = {
        ...parsed,
        cookies: (parsed.cookies ?? []).map((c) => ({ ...c, value: canary() })),
      };
      if (!wrongTokenState.cookies.length) wrongTokenState = null;
    } catch { wrongTokenState = null; }
    check("vault-negative: wrong-token storage state constructed", wrongTokenState !== null);
    const negatives = [
      // No session at all, real code.
      { name: "vault-negative-unauthenticated", code: claimCode, needles: [secret], state: undefined },
      // Another tenant's (random) session token, real code.
      { name: "vault-negative-wrong-session", code: claimCode, needles: [secret], state: wrongTokenState },
      // Seeded member, tampered secret: wrong claim proof.
      { name: "vault-negative-wrong-proof", code: `rvh1_${vaultHex}_${tamperedSecret}`, needles: [secret, tamperedSecret], state: storageState },
      // Seeded member + real secret, another tenant's vault id.
      { name: "vault-negative-other-vault", code: `rvh1_${"0".repeat(31)}9_${secret}`, needles: [secret], state: storageState },
    ];
    for (const neg of negatives) {
      if (neg.name === "vault-negative-wrong-session" && !neg.state) continue;
      const negHar = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "rout-har-")), `${neg.name}.har`);
      const negContext = await browser.newContext({
        recordHar: { path: negHar, mode: "full", content: "omit" },
        ...(neg.state ? { storageState: neg.state } : {}),
      });
      const negPage = await negContext.newPage();
      const negConsole = [];
      negPage.on("console", (m) => negConsole.push(m.text()));
      negPage.on("pageerror", (e) => negConsole.push(String(e)));
      const negInitialHistory = await negPage.evaluate(() => history.length).catch(() => 0);
      await negPage.goto(`${base}/studio/workspaces/claim#${neg.code}`,
        { waitUntil: "domcontentloaded", timeout: 60_000 }).catch(() => {});
      // Settle = alert rendered, sign-in route, or (the failure we
      // are hunting) the decrypted summary. A blank/crashed page
      // never settles and fails instead of passing as a refusal.
      const settled = await negPage.waitForFunction(() =>
        document.querySelector('[role="alert"]') !== null ||
        location.pathname.includes("sign-in") ||
        document.body.innerText.includes("CI HAR fixture workspace"),
        null, { timeout: 30_000 }).then(() => true).catch(() => false);
      check(`${neg.name}: page settled (alert or sign-in, not blank)`, settled, negPage.url().split("#")[0]);
      const summaryShown = await negPage.getByText("CI HAR fixture workspace", { exact: true })
        .isVisible().catch(() => false);
      check(`${neg.name}: decrypted summary NOT rendered`, !summaryShown);
      const negSurfaces = await negPage.evaluate(collectCanarySurfaces)
        .catch((e) => ({ errors: [String(e?.name ?? "evaluate failed")], counts: { performanceEntries: 0, indexedDbDatabases: 0, cacheNames: 0 }, performanceEntryKinds: [], performance: "", indexedDB: "", cacheStorage: "", historyState: "", windowName: "", localStorage: "", sessionStorage: "" }));
      const negUrl = negPage.url();
      await negContext.close();
      const negEntries = JSON.parse(fs.readFileSync(negHar, "utf8")).log?.entries ?? [];
      fs.rmSync(path.dirname(negHar), { recursive: true, force: true });
      const negWire = neg.needles.reduce(
        (n, needle) => n + negEntries.reduce((m, e) => m + harEntryHits(e, needle), 0), 0);
      check(`${neg.name}: HAR captured real traffic`, negEntries.length > 0, `${negEntries.length} entries`);
      check(`${neg.name}: 0 canary on the wire (urls/headers/bodies)`, negWire === 0, `${negWire} hits`);
      check(`${neg.name}: 0 canary in console/pageerror`,
        negConsole.every((t) => neg.needles.every((needle) => !t.includes(needle))));
      check(`${neg.name}: 0 canary in localStorage`,
        neg.needles.every((needle) => !negSurfaces.localStorage.includes(needle)));
      check(`${neg.name}: 0 canary in sessionStorage`,
        neg.needles.every((needle) => !negSurfaces.sessionStorage.includes(needle)));
      checkSurfaces(neg.name, negSurfaces, neg.needles);
      checkHopEvidence(neg.name, negEntries, "/studio/workspaces/claim",
        negInitialHistory, negSurfaces.counts.historyLength);
      check(`${neg.name}: fragment stripped from final URL`,
        neg.needles.every((needle) => !negUrl.includes(needle)) && !negUrl.includes("rout-hop"));
    }
  } else if (requireVaultFixture) {
    check("vault-claim-authenticated: fixture present (--require-authenticated-vault)", false,
      "HAR_VAULT_STORAGE_STATE + HAR_VAULT_CLAIM_CODE must both be set");
  } else {
    notes.push("note vault-claim-authenticated: NOT RUN (no HAR_VAULT_STORAGE_STATE + HAR_VAULT_CLAIM_CODE fixture)");
  }
} finally {
  await browser.close();
}

for (const line of notes) console.log(line);
if (failures.length) {
  console.error(`HAR LEAK GATE FAILED: ${failures.join("; ")}`);
  process.exit(1);
}
console.log("HAR LEAK GATE PASS");
