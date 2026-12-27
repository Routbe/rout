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
 * or localStorage. sessionStorage is reported separately: /sign
 * deliberately stashes its fragment there for the sign-in detour
 * (src/routes/sign.$requestId.tsx), so it is counted, not failed.
 * The final URL must be fragment-free on every page: /sign and
 * /w/<slug>/ask both strip the fragment after reading it, so a
 * canary still in the address bar (history/shoulder-surfing
 * exposure) fails the gate.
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
    url: (c) => `${base}/sign/00000000-0000-4000-8000-000000000000#k=${c}`,
    expectUrlClean: true,
  },
  {
    name: "workspace-ask",
    url: (c) => `${base}/w/har-leak-probe/ask#token=${c}`,
    expectUrlClean: true, // fragment stripped after read (WorkspaceAskPage)
  },
  {
    name: "vault-claim-redirect",
    url: (c) => `${base}/studio/workspaces/claim#rvh1_${"0".repeat(32)}_${c}`,
    expectUrlClean: true,
  },
];

const browser = await chromium.launch({
  executablePath: chromeBin,
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
});
try {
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
    let navError = "";
    try {
      await page.goto(spec.url(secret), { waitUntil: "networkidle", timeout: 60_000 });
    } catch (e) {
      navError = e instanceof Error ? e.name : "error";
      await page.waitForTimeout(2_000).catch(() => {});
    }
    const storage = await page
      .evaluate(() => {
        const dump = (s) => Object.fromEntries(Object.keys(s).map((k) => [k, s.getItem(k)]));
        return { local: dump(localStorage), session: dump(sessionStorage) };
      })
      .catch(() => ({ local: {}, session: {} }));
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
    const localHits = JSON.stringify(storage.local).includes(secret) ? 1 : 0;
    const sessionHits = JSON.stringify(storage.session).includes(secret) ? 1 : 0;

    check(`${spec.name}: HAR captured real traffic`, entries.length > 0, `${entries.length} entries${navError ? `, nav ${navError}` : ""}`);
    check(`${spec.name}: 0 canary in request URLs/query`, queryHits === 0, `${queryHits} hits`);
    check(`${spec.name}: 0 canary in Referer`, refererHits === 0, `${refererHits} hits`);
    check(`${spec.name}: 0 canary on the wire (urls/headers/bodies)`, wireHits === 0, `${wireHits} hits`);
    check(`${spec.name}: 0 canary in console/pageerror`, consoleHits === 0, `${consoleHits} hits`);
    check(`${spec.name}: 0 canary in localStorage`, localHits === 0, `${localHits} hits`);
    if (spec.name === "sign") {
      notes.push(`note ${spec.name}: sessionStorage canary ${sessionHits ? "present (by design on /sign)" : "absent"}`);
    } else {
      check(`${spec.name}: 0 canary in sessionStorage`, sessionHits === 0, `${sessionHits} hits`);
    }
    const urlClean = !finalUrl.includes(secret);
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
    const storage = await page
      .evaluate(() => {
        const dump = (s) => Object.fromEntries(Object.keys(s).map((k) => [k, s.getItem(k)]));
        return { local: dump(localStorage), session: dump(sessionStorage) };
      })
      .catch(() => ({ local: {}, session: {} }));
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
      !JSON.stringify(storage.local).includes(secret));
    check("vault-claim-authenticated: 0 canary in sessionStorage",
      !JSON.stringify(storage.session).includes(secret));
    check("vault-claim-authenticated: stayed on the claim page (no sign-in redirect)",
      new URL(finalUrl).pathname === "/studio/workspaces/claim", new URL(finalUrl).pathname);
    check("vault-claim-authenticated: fragment stripped from final URL", !finalUrl.includes(secret));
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
