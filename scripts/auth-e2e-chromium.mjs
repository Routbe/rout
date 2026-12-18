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
 *   4. Crypto-enclave worker: fetched under its emitted hashed name
 *      (TrustedScriptURL allowlist shape), answered 200 with the
 *      origin-isolated worker headers (COEP/CSP/CORP), no loading
 *      failure — and a real enclave roundtrip: the magic-link proof
 *      above only exists if takeProof's enclave hash op answered
 *      (altcha-client identity hash), so proof + crypto-worker fetch
 *      together prove the enclave started and replied. Any runtime
 *      exception (incl. TrustedHTML sink throws, which the old
 *      /trustedscript/ filter missed) fails the gate.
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

  // Console/network verdict: zero CSP / Trusted Types errors anywhere,
  // and zero uncaught runtime exceptions — a TrustedHTML sink throw
  // ("Failed to set the 'innerHTML' property ... requires 'TrustedHTML'
  // assignment") is a Runtime.exceptionThrown whose text matches
  // neither /trustedscript/ nor the old Log-only breadth.
  const securityErrors = [];
  const exceptions = [];
  const enclaveSignals = [];
  const workerRequests = [];
  const cryptoWorkerResponses = [];
  const cryptoWorkerRequests = [];
  const requestUrls = new Map();
  const SECURITY_TEXT = /trusted ?(types|html|script)|content security policy|refused to/i;
  const ENCLAVE_TEXT = /enclave_(unavailable|crashed)|trusted_types_policy_unavailable:[a-z-]+/i;
  for (const e of events) {
    if (e.method === "Log.entryAdded" && e.params.entry.level === "error") {
      const text = e.params.entry.text || "";
      if (SECURITY_TEXT.test(text)) securityErrors.push(text);
      if (ENCLAVE_TEXT.test(text)) enclaveSignals.push(text);
    }
    if (e.method === "Runtime.consoleAPICalled" && e.params.type === "error") {
      const text = (e.params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
      if (ENCLAVE_TEXT.test(text)) enclaveSignals.push(text);
    }
    if (e.method === "Runtime.exceptionThrown") {
      const text =
        e.params.exceptionDetails?.exception?.description || e.params.exceptionDetails?.text || "";
      exceptions.push(text);
      if (SECURITY_TEXT.test(text)) securityErrors.push(text);
      if (ENCLAVE_TEXT.test(text)) enclaveSignals.push(text);
    }
    if (e.method === "Network.requestWillBeSent") {
      requestUrls.set(e.params.requestId, e.params.request.url);
      if (e.params.request.url.includes("/workers/rout-pow.js")) {
        workerRequests.push(e.params.request.url);
      }
      if (
        /\/assets\/crypto\.worker-[A-Za-z0-9_-]+\.js$/.test(new URL(e.params.request.url).pathname)
      ) {
        cryptoWorkerRequests.push(e.params.request.url);
      }
    }
    if (e.method === "Network.responseReceived") {
      const url = e.params.response?.url || "";
      if (/\/assets\/crypto\.worker-[A-Za-z0-9_-]+\.js$/.test(new URL(url).pathname)) {
        const headers = {};
        for (const [k, v] of Object.entries(e.params.response.headers || {})) {
          headers[k.toLowerCase()] = v;
        }
        cryptoWorkerResponses.push({ url, status: e.params.response.status, headers });
      }
    }
    if (e.method === "Network.loadingFailed") {
      const url = requestUrls.get(e.params.requestId) || "";
      if (e.params.blockedReason === "coep-frame-resource-needs-coep-header") {
        securityErrors.push("COEP blocked a worker/resource: ERR_BLOCKED_BY_RESPONSE");
      } else if (/\/assets\/[^/]*worker[^/]*\.(js|mjs)$/.test(url)) {
        securityErrors.push(
          `worker asset failed to load: ${new URL(url).pathname} (${e.params.errorText || "loadingFailed"})`,
        );
      }
    }
  }
  check(
    "zero CSP/Trusted-Types console errors",
    securityErrors.length === 0,
    securityErrors.join(" | "),
  );
  check(
    "zero uncaught runtime exceptions (TrustedHTML sinks included)",
    exceptions.length === 0,
    exceptions.join(" | ").slice(0, 500),
  );
  check(
    "dedicated proof-of-work worker fetched same-origin",
    workerRequests.length > 0,
    JSON.stringify(workerRequests),
  );
  // Crypto-enclave worker: emitted name must match the TrustedScriptURL
  // allowlist shape, and the response must carry the origin-isolated
  // headers a COEP document demands (the Nitro hook app-direct, the
  // Caddy backstop at the edge — same values, parity-tested).
  // The dedicated-worker script response is reported on the worker
  // target, not the page session, so responseReceived may never fire
  // here even though the request did. Fetch the exact emitted URL the
  // browser requested and assert status/headers on that response; the
  // browser-side fetch itself is proven by the request + roundtrip.
  let cryptoWorker = cryptoWorkerResponses[0];
  if (!cryptoWorker && cryptoWorkerRequests[0]) {
    try {
      // Reconstruct from the operator-supplied base plus the
      // regex-pinned basename only: the browser-reported URL is never
      // fetched as-is (no SSRF surface through a page-controlled URL).
      const reported = new URL(cryptoWorkerRequests[0]);
      const baseUrl = new URL(base);
      const basename = /^\/assets\/(crypto\.worker-[A-Za-z0-9_-]+\.js)$/.exec(
        reported.pathname,
      )?.[1];
      // Host allowlist: the gate only ever fetches its known targets
      // (local CI app, the two production hosts), never a host taken
      // from the page or an arbitrary --url value.
      const allowedHosts = new Set(["127.0.0.1", "localhost", "rout.be", "rout.dlp.li"]);
      if (!allowedHosts.has(baseUrl.hostname)) {
        throw new Error(`gate target host not allowlisted for worker fetch: ${baseUrl.hostname}`);
      }
      if (reported.origin !== baseUrl.origin || !basename) {
        throw new Error(`crypto worker URL outside gate origin/allowlist: ${reported.pathname}`);
      }
      const workerUrl = new URL(`/assets/${basename}`, baseUrl);
      const res = await fetch(workerUrl);
      const headers = {};
      res.headers.forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
      await res.arrayBuffer();
      cryptoWorker = { url: workerUrl.href, status: res.status, headers };
    } catch (err) {
      check("crypto-enclave worker URL fetchable from gate", false, String(err));
    }
  }
  check(
    "crypto-enclave worker fetched under allowlisted emitted name",
    Boolean(cryptoWorker),
    cryptoWorker
      ? new URL(cryptoWorker.url).pathname
      : "no /assets/crypto.worker-<hash>.js response seen",
  );
  if (cryptoWorker) {
    const h = cryptoWorker.headers;
    check(
      "crypto-enclave worker answered 200",
      cryptoWorker.status === 200,
      String(cryptoWorker.status),
    );
    check(
      "crypto-enclave worker carries COEP/CORP/COOP isolation headers",
      h["cross-origin-embedder-policy"] === "require-corp" &&
        h["cross-origin-resource-policy"] === "same-origin" &&
        h["cross-origin-opener-policy"] === "same-origin",
      JSON.stringify({
        coep: h["cross-origin-embedder-policy"],
        corp: h["cross-origin-resource-policy"],
        coop: h["cross-origin-opener-policy"],
      }),
    );
    check(
      "crypto-enclave worker carries worker CSP (no network, wasm only in worker)",
      (h["content-security-policy"] || "").includes("default-src 'none'") &&
        (h["content-security-policy"] || "").includes("connect-src 'none'") &&
        (h["content-security-policy"] || "").includes("'wasm-unsafe-eval'"),
      h["content-security-policy"] || "(missing)",
    );
  }
  // Enclave roundtrip: the intercepted magic-link proof could only be
  // produced after takeProof(email) resolved the enclave identity hash
  // (hash.sha256Hex in the crypto worker) and the PoW worker solved.
  // Attribute failure with any enclave error name the page surfaced.
  check(
    "enclave roundtrip answered (identity hash -> proof header)",
    Boolean(magicLinkProof) && Boolean(cryptoWorker),
    enclaveSignals.length ? enclaveSignals.join(" | ").slice(0, 300) : "no enclave error signal",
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
