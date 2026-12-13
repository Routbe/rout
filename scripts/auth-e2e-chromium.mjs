#!/usr/bin/env node
/**
 * Auth E2E gate in real headless Chromium (CDP, no dependencies).
 *
 * Why this exists: #67's Trusted Types enforcement broke every lazily
 * started worker (proof-of-work, crypto enclave) on first interaction
 * while page loads stayed clean — unit/header tests cannot see that.
 * This gate drives the real flows and fails on any CSP / Trusted Types
 * console error:
 *   1. /login e-mail flow: focus (arms the proof-of-work), type, submit.
 *      The magic-link request is intercepted at the network layer and
 *      answered locally, so no e-mail is sent and no database is needed;
 *      the gate asserts the request carried a v2 proof header.
 *   2. Passkey button with a CDP virtual authenticator present.
 *   3. OAuth authorize page load.
 * Usage: node scripts/auth-e2e-chromium.mjs [--url https://rout.dlp.li]
 * Chrome binary: $CHROME_BIN, else google-chrome / chromium on PATH.
 * Extra Chromium flags: $CHROME_FLAGS (space-separated).
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const base = (urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:3000").replace(/\/$/, "");
const chromeBin = process.env.CHROME_BIN || "google-chrome";
const extraFlags = (process.env.CHROME_FLAGS || "").split(/\s+/).filter(Boolean);
const port = 9339;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "rout-auth-e2e-"));
const chrome = spawn(
  chromeBin,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-dev-shm-usage",
    ...extraFlags,
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profile}`,
    "about:blank",
  ],
  { stdio: ["ignore", "pipe", "pipe"] },
);
let chromeStderr = "";
chrome.stderr.on("data", (d) => (chromeStderr += d));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitJson(p) {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}${p}`);
      if (r.ok) return await r.json();
    } catch {}
    await sleep(500);
  }
  throw new Error(`chromium devtools did not start: ${chromeStderr.slice(-500)}`);
}

const failures = [];
const notes = [];
function check(name, ok, detail = "") {
  notes.push(`${ok ? "ok" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
}

try {
  const page = (await waitJson("/json/list")).find((t) => t.type === "page");
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => {
    ws.onopen = res;
    ws.onerror = rej;
  });
  let id = 0;
  const pending = new Map();
  const events = [];
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      pending.get(m.id)(m);
      pending.delete(m.id);
    } else if (m.method) events.push(m);
  };
  const send = (method, params = {}) =>
    new Promise((res) => {
      const i = ++id;
      pending.set(i, res);
      ws.send(JSON.stringify({ id: i, method, params }));
    });
  await send("Page.enable");
  await send("Runtime.enable");
  await send("Log.enable");
  await send("Network.enable");
  // Intercept the magic-link submit: capture the proof header, answer
  // locally, never send e-mail and never touch a database.
  await send("Fetch.enable", {
    patterns: [{ urlPattern: "*sign-in/magic-link*", requestStage: "Request" }],
  });
  let magicLinkProof = null;
  const handledFetch = new Set();
  const pumpFetch = setInterval(async () => {
    for (const e of events) {
      if (e.method === "Fetch.requestPaused" && !handledFetch.has(e.params.requestId)) {
        handledFetch.add(e.params.requestId);
        magicLinkProof =
          e.params.request.headers["x-altcha"] || e.params.request.headers["X-Altcha"] || null;
        await send("Fetch.fulfillRequest", {
          requestId: e.params.requestId,
          responseCode: 200,
          responseHeaders: [{ name: "content-type", value: "application/json" }],
          body: Buffer.from(JSON.stringify({ status: true })).toString("base64"),
        });
      }
    }
  }, 200);

  async function evl(expression) {
    const r = await send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    return r.result?.result?.value ?? r.result?.exceptionDetails?.exception?.description;
  }
  async function waitFor(expression, timeoutMs, label) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      if (await evl(expression)) return true;
      await sleep(500);
    }
    check(label, false, `timeout ${timeoutMs}ms`);
    return false;
  }

  // 1. E-mail flow on /login (or the sign-in page the target redirects to).
  await send("Page.navigate", { url: `${base}/login` });
  await waitFor(
    "Boolean(document.querySelector('#auth-email'))",
    30_000,
    "login page renders e-mail field",
  );
  await sleep(3000); // hydration
  const isolated = await evl("crossOriginIsolated");
  check("login document cross-origin isolated (COOP/COEP)", isolated === true, String(isolated));
  await evl("document.querySelector('#auth-email').focus(); true");
  await send("Input.insertText", { text: "test@example.invalid" });
  // The proof-of-work worker must be fetched and solve: the retry line
  // ("Security check could not load") is the #67 regression signature.
  await sleep(6000);
  const afterFocus = await evl("document.body.innerText");
  check(
    "proof-of-work solves after e-mail focus (no retry line)",
    !/could not load|kon niet laden|Try again|Probeer opnieuw/i.test(afterFocus || ""),
  );
  // 2. Passkey surface with a virtual authenticator.
  await send("WebAuthn.enable");
  await send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  }).catch(() => {});
  const passkeyButton = await evl(
    "Boolean([...document.querySelectorAll('button')].find(b => /passkey/i.test(b.textContent)))",
  );
  check("passkey sign-in button present", passkeyButton === true);

  await evl(
    "[...document.querySelectorAll('button')].find(b => /continue with email|verder met e-mail/i.test(b.textContent))?.click(); true",
  );
  await waitFor("true", 1, "noop").catch(() => {});
  await sleep(8000);
  check("magic-link submit carried a proof header", Boolean(magicLinkProof));
  if (magicLinkProof) {
    try {
      const proof = JSON.parse(Buffer.from(magicLinkProof, "base64").toString("utf8"));
      check(
        "proof is v2 memory-hard with nonce",
        proof.v === 2 && proof.algorithm === "ROUT-MH-SHA256" && /^\d+$/.test(proof.nonce),
        JSON.stringify({ v: proof.v, algorithm: proof.algorithm }),
      );
    } catch {
      check("proof is v2 memory-hard with nonce", false, "unparseable proof");
    }
  }

  // 3. OAuth authorize page.
  await send("Page.navigate", {
    url: `${base}/oauth/authorize?client_id=e2e-gate&response_type=code&redirect_uri=${encodeURIComponent(base + "/")}&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256`,
  });
  await sleep(6000);
  check("oauth authorize page loads", Boolean(await evl("document.body.innerText.length > 0")));

  clearInterval(pumpFetch);

  // Console/network verdict: zero CSP / Trusted Types errors anywhere.
  const securityErrors = [];
  const workerRequests = [];
  for (const e of events) {
    if (e.method === "Log.entryAdded" && e.params.entry.level === "error") {
      const text = e.params.entry.text || "";
      if (/content security policy|trusted ?types|trustedscript|refused to/i.test(text)) {
        securityErrors.push(text);
      }
    }
    if (e.method === "Runtime.exceptionThrown") {
      const text = e.params.exceptionDetails?.exception?.description || "";
      if (/trustedscript|content security policy/i.test(text)) securityErrors.push(text);
    }
    if (
      e.method === "Network.requestWillBeSent" &&
      e.params.request.url.includes("/workers/rout-pow.js")
    ) {
      workerRequests.push(e.params.request.url);
    }
    if (
      e.method === "Network.loadingFailed" &&
      e.params.blockedReason === "coep-frame-resource-needs-coep-header"
    ) {
      securityErrors.push("COEP blocked a worker/resource: ERR_BLOCKED_BY_RESPONSE");
    }
  }
  check("zero CSP/Trusted-Types console errors", securityErrors.length === 0, securityErrors.join(" | "));
  check(
    "dedicated proof-of-work worker fetched same-origin",
    workerRequests.length > 0,
    JSON.stringify(workerRequests),
  );

  ws.close();
} finally {
  chrome.kill("SIGKILL");
  try {
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  } catch {
    // Chrome may still be flushing its profile; a leftover temp dir in
    // CI must not fail a gate that already passed its checks.
  }
}

for (const line of notes) console.log(line);
if (failures.length) {
  console.error(`auth e2e gate FAILED: ${failures.join(", ")}`);
  process.exit(1);
}
console.log("auth e2e gate passed");
