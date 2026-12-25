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
 *   4. Enclave decoupling: the magic-link proof above is produced
 *      WITHOUT the crypto enclave — the altcha identity hash is a
 *      public-salt throttle bucket computed with crypto.subtle, so
 *      no /assets/crypto.worker-<hash>.js fetch and no enclave error
 *      signal may appear during the auth flows. (This gate previously
 *      proved the opposite coupling: proof + crypto-worker fetch as
 *      an enclave roundtrip. That real-browser enclave-start/header
 *      coverage is NOT replaced here; it needs an authenticated
 *      vault/ledger flow or a dedicated enclave probe — tracked as a
 *      gap in the decoupling PR. If the worker is fetched anyway,
 *      its isolation headers are still checked below.) Any runtime
 *      exception (incl. TrustedHTML sink throws, which the old
 *      /trustedscript/ filter missed) fails the gate.
 *   5. Logged-in dashboard charts (real-mail mode, public host): the
 *      session from the code redeem client-navigates to
 *      /dashboard/assets, where the scan Sparkline and the visitor
 *      DayChart must render seeded real content (DynStyle bars via
 *      CSSOM on a client mount), then on to the Studio analytics tab
 *      whose recharts AreaChart must draw its area path and tooltip.
 *      This was the last TT surface with no logged-in fixture.
 *   6. Former identity-policy surfaces under TT enforcement, reached
 *      by client-side navigation where the app links there: gateway
 *      (JSON-LD head script + DynStyle), QR frame library + framed
 *      preview (SVG as React elements), /developers button-kit
 *      preview, and a docs page whose Shiki code block renders from
 *      tokens. The served CSP must name exactly [rout-worker].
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
const mobile = args.includes("--mobile");
const expectXRobots = args.includes("--expect-x-robots");
// Unverified-member leg: session proof only, no seeded chart data.
const skipCharts = process.env.AUTH_E2E_SKIP_CHARTS === "1";
// Real-mail mode (boot e2e): do not intercept the magic-link submit;
// the app sends through the CI fake Brevo endpoint, this gate reads
// the captured payload, redeems the 8-character code in the UI (which
// navigates to the magic link) and asserts a session, never a 500.
const realMailEmail = process.env.AUTH_E2E_REAL_MAIL_EMAIL || "";
const fakeBrevoCapture = process.env.AUTH_E2E_FAKE_BREVO_CAPTURE || "";
const chromeBin = process.env.CHROME_BIN || "google-chrome";
const extraFlags = (process.env.CHROME_FLAGS || "").split(/\s+/).filter(Boolean);
// Host-resolver rules contain spaces; pass via dedicated env so they
// stay one flag (space-split = "Multiple targets are not supported").
if (process.env.CHROME_HOST_RESOLVER_RULES) {
  extraFlags.push(`--host-resolver-rules=${process.env.CHROME_HOST_RESOLVER_RULES}`);
}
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
  // Cold cache always (fresh profile + cache disabled): the live
  // enclave_crashed was observed incognito/cold, where no stale good
  // asset copy can mask a broken worker response.
  await send("Network.setCacheDisabled", { cacheDisabled: true });
  if (mobile) {
    await send("Emulation.setDeviceMetricsOverride", {
      width: 412, height: 915, deviceScaleFactor: 2.625, mobile: true,
    });
    await send("Emulation.setUserAgentOverride", {
      userAgent:
        "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36",
    });
  }
  // Intercept the magic-link submit: capture the proof header, answer
  // locally, never send e-mail and never touch a database. Also pause
  // the crypto-enclave worker script at the response stage to capture
  // its real status/headers (the dedicated-worker response is reported
  // on the worker target, so Network.responseReceived on this page
  // session never sees it), then continue it unchanged.
  await send("Fetch.enable", {
    patterns: [
      ...(realMailEmail ? [] : [{ urlPattern: "*sign-in/magic-link*", requestStage: "Request" }]),
      { urlPattern: "*/assets/crypto.worker-*.js", requestStage: "Response" },
      { urlPattern: "*/login*", requestStage: "Response" },
      { urlPattern: "*/auth/sign-in*", requestStage: "Response" },
      { urlPattern: "*/_serverFn/*", requestStage: "Response" },
    ],
  });
  let magicLinkProof = null;
  let cryptoWorkerFetchResponse = null;
  let documentHeaderCounts = null;
  const countHeaders = (list) => {
    const counts = {};
    for (const h of list || []) {
      const k = h.name.toLowerCase();
      counts[k] = (counts[k] || 0) + 1;
    }
    return counts;
  };
  const handledFetch = new Set();
  const pumpFetch = setInterval(async () => {
    for (const e of events) {
      if (e.method === "Fetch.requestPaused" && !handledFetch.has(e.params.requestId)) {
        handledFetch.add(e.params.requestId);
        if (e.params.responseStatusCode !== undefined) {
          const headers = {};
          for (const h of e.params.responseHeaders || []) {
            headers[h.name.toLowerCase()] = h.value;
          }
          // Raw list counts, case-insensitive, no dict collapse:
          // duplicated COEP (Nitro + plain Caddy header ops) is
          // invalid and blocks the worker — enclave_crashed live
          // 2026-12-18. Values alone cannot see that class.
          const headerCounts = countHeaders(e.params.responseHeaders);
          if (/\/assets\/crypto\.worker-/.test(e.params.request.url)) {
            cryptoWorkerFetchResponse = {
              url: e.params.request.url,
              status: e.params.responseStatusCode,
              headers,
              headerCounts,
            };
          } else if (e.params.request.url.includes("/_serverFn/")) {
            try {
              const body = await send("Fetch.getResponseBody", { requestId: e.params.requestId });
              const text = body.result?.base64Encoded
                ? Buffer.from(body.result.body || "", "base64").toString("utf8")
                : body.result?.body || "";
              if (/verbindingsprobleem|\"error\"/.test(text)) {
                notes.push(
                  `serverFn-error ${e.params.request.url.split("/_serverFn/")[1]?.slice(0, 12)} status=${e.params.responseStatusCode} ${text.slice(0, 160)}`,
                );
              }
            } catch {}
          } else if (e.params.responseStatusCode === 200) {
            documentHeaderCounts = headerCounts;
          }
          await send("Fetch.continueResponse", { requestId: e.params.requestId });
          continue;
        }
        magicLinkProof =
          e.params.request.headers["x-altcha"] || e.params.request.headers["X-Altcha"] || null;
        if (realMailEmail) {
          await send("Fetch.continueRequest", { requestId: e.params.requestId });
          continue;
        }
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
  await send("Input.insertText", { text: realMailEmail || "test@example.invalid" });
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
    "[...document.querySelectorAll('button')].find(b => /continue with email|verder met e-mail|send me a sign-in link|stuur me een inloglink/i.test(b.textContent))?.click(); true",
  );
  await waitFor("true", 1, "noop").catch(() => {});
  await sleep(8000);
  if (!realMailEmail) check("magic-link submit carried a proof header", Boolean(magicLinkProof));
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

  if (realMailEmail) {
    // Wait for the fake Brevo capture for this host's sign-in mail.
    let mail = null;
    for (let i = 0; i < 60 && !mail; i++) {
      try {
        const lines = fs.readFileSync(fakeBrevoCapture, "utf8").trim().split("\n").filter(Boolean);
        for (const line of lines) {
          const rec = JSON.parse(line);
          const html = rec.payload?.htmlContent || "";
          if (rec.payload?.to?.[0]?.email === realMailEmail && html.includes(new URL(base).host)) mail = rec;
        }
      } catch {}
      if (!mail) await sleep(500);
    }
    check("fake Brevo captured sign-in mail (HTTPS payload, no SMTP)", Boolean(mail));
    if (mail) {
      check("brevo api-key header format", mail.apiKeyFormatOk === true);
      check("brevo sender is @send.rout.be (DMARC guard)", /@send\.rout\.be$/.test(mail.payload?.sender?.email || ""), mail.payload?.sender?.email);
      const html = mail.payload.htmlContent || "";
      const link = (html.match(/https:\/\/[^"'\s<>]+magic-link\/verify[^"'\s<>]*/) || [])[0]?.replace(/&amp;/g, "&");
      const code = (html.match(/>([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})</) || html.match(/Code: ([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})/) || [])[1];
      check("mail carries magic link + 8-character code", Boolean(link && code));
      console.log("auth_e2e_magic_responses", JSON.stringify(events.filter(e=>e.method==="Network.responseReceived"&&/magic-link/.test(e.params?.response?.url||"")).map(e=>e.params.response.status)));
      console.log("auth_e2e_body_after_submit", JSON.stringify((await evl("document.body.innerText.slice(0,400)")) || ""));
      // Scanner simulation + cross-device isolation. A mail scanner
      // GETs and HEADs the mailed URL before the member acts: both
      // must be inert (200 confirmation/headers, no session), and
      // the code redeem below must still succeed afterwards.
      if (link) {
        const scanner = await evl(`(async () => {
          const out = {};
          for (const method of ["GET", "HEAD", "GET"]) {
            const r = await fetch(${JSON.stringify(link)}, { method, credentials: "include" });
            out[method] = { status: r.status, type: r.headers.get("content-type"), body: (await r.text()).length };
          }
          return out;
        })()`);
        check(
          "scanner GET/HEAD on mailed link inert (200, no session minted)",
          scanner?.GET?.status === 200 && scanner?.HEAD?.status === 200 && scanner?.HEAD?.body === 0,
          JSON.stringify(scanner),
        );
      }
      // Cross-device: this browser requested the link, so it holds
      // the ml_binding cookie — which alone would carry the redeem
      // POST and mask a broken code-proof path. Delete it, prove it
      // is gone, and let the typed code's proof assertion be the
      // only thing that can redeem, exactly as on a phone that
      // never requested the link.
      const bindingBefore = await send("Network.getCookies", { urls: [`${base}/api/auth/magic-link/verify`] });
      check(
        "ml_binding cookie issued to requesting browser",
        (bindingBefore.result?.cookies || []).some((c) => c.name === "ml_binding"),
      );
      await send("Network.deleteCookies", { name: "ml_binding", url: `${base}/api/auth/magic-link/verify` });
      const bindingAfter = await send("Network.getCookies", { urls: [`${base}/api/auth/magic-link/verify`] });
      check(
        "ml_binding cookie deleted before code redeem (cross-device isolation)",
        !(bindingAfter.result?.cookies || []).some((c) => c.name === "ml_binding"),
      );
      await waitFor("Boolean(document.querySelector('#auth-mail-code'))", 15_000, "code redeem form renders");
      await evl("document.querySelector('#auth-mail-code').focus(); true");
      await send("Input.insertText", { text: code || "" });
      await sleep(500);
      await evl("[...document.querySelectorAll('button')].find(b => !b.disabled && b.type === 'submit')?.click(); true");
      // Code redeem assigns the magic link; verify creates the session
      // (or the 2FA step). Either way: no 500 page, session cookie set.
      let sessionOk = false;
      for (let i = 0; i < 40 && !sessionOk; i++) {
        await sleep(500);
        const cookies = await send("Network.getCookies", { urls: [base] });
        sessionOk = (cookies.result?.cookies || []).some((c) => /session_token|two_factor/.test(c.name));
      }
      console.log("auth_e2e_redeem_responses", JSON.stringify(events.filter(e=>e.method==="Network.responseReceived").map(e=>[e.params.response.url.split("?")[0],e.params.response.status]).filter(([u])=>/auth|login|_serverFn|redeem/.test(u))));
      const loc = await evl("location.href");
      const bodyText = await evl("document.body.innerText.slice(0,200)");
      check("code+proof verify created session/2FA without binding cookie, no HTTP 500", sessionOk, `${loc} ${bodyText}`);
    }
  }

  // 2b. Logged-in dashboard charts, reached by client navigation.
  // Only real-mail mode has a session, and only the public host serves
  // the dashboard (the admin host lands on /admin). The CI seed gives
  // the owner tracked-QR scans and profile visits, so every chart
  // below must show real content — an empty-state render fails here
  // instead of passing as a clean page load. The zero CSP/TT-error
  // and zero-exception verdicts at the end cover this whole leg.
  if (realMailEmail && !expectXRobots && !skipCharts) {
    await waitFor(
      "location.pathname.startsWith('/dashboard')",
      30_000,
      "post-auth landing is the logged-in dashboard",
    );
    await waitFor(
      "Boolean(document.querySelector('a[href=\"/dashboard/assets\"]'))",
      60_000,
      "dashboard renders assets link after session check",
    );
    const assetsLink = await evl(
      "const a=document.querySelector('a[href=\"/dashboard/assets\"]'); if(a){a.click(); true} else false",
    );
    check("dashboard links to /dashboard/assets (client nav)", assetsLink === true,
      assetsLink ? "" : `${await evl("location.href")} ${(await evl("document.body.innerText.slice(0,300)")) || ""}`);
    await waitFor(
      "location.pathname === '/dashboard/assets'",
      30_000,
      "client navigation reaches /dashboard/assets",
    );
    // Sparkline: 14 DynStyle bars, seeded scans make some tall. The
    // bars mount client-side, so their heights arrive via CSSOM —
    // exactly the style sink class TT/CSP enforcement must not break.
    await waitFor(
      `[...document.querySelectorAll('div[role="img"]')].some(el => el.children.length === 14)`,
      30_000,
      "dashboard scan sparkline renders 14 bars",
    );
    const spark = await evl(
      `(() => { const el=[...document.querySelectorAll('div[role="img"]')].find(e=>e.children.length===14);
        if(!el) return null;
        const heights=[...el.children].map(c=>c.getBoundingClientRect().height);
        return { bars: heights.length, tall: heights.filter(h=>h>8).length,
                 max: Math.round(Math.max(...heights)) }; })()`,
    );
    check(
      "sparkline bars carry seeded scan heights (CSSOM, not empty state)",
      Boolean(spark && spark.bars === 14 && spark.tall >= 3 && spark.max > 20),
      JSON.stringify(spark),
    );
    // Visitor DayChart: one titled bar per seeded visit day.
    await waitFor(
      `[...document.querySelectorAll('div[role="img"] div[title]')].length >= 3`,
      30_000,
      "visitor day chart renders seeded visit bars",
    );
    const dayChart = await evl(
      `(() => { const bars=[...document.querySelectorAll('div[role="img"] div[title]')]
          .map(d=>d.title).filter(t=>/^\\d{4}-\\d{2}-\\d{2}: [1-9]\\d*$/.test(t));
        return { bars: bars.length, sample: bars.slice(0,3) }; })()`,
    );
    check(
      "visitor day chart bars carry seeded dates and counts",
      Boolean(dayChart && dayChart.bars >= 3),
      JSON.stringify(dayChart),
    );

    // Studio analytics: recharts AreaChart over the same seeded scans.
    await waitFor(
      "Boolean(document.querySelector('a[href=\"/studio\"]'))",
      30_000,
      "dashboard renders studio link",
    );
    let studioLink = false;
    for (let i = 0; i < 10 && !studioLink; i++) {
      studioLink = await evl(
        "(() => { const a=document.querySelector('a[href=\"/studio\"]'); if(a){a.click(); return true} return false })()",
      );
      if (!studioLink) await sleep(1000);
    }
    check("dashboard links to /studio (client nav)", studioLink === true,
      `click=${JSON.stringify(studioLink)} hrefs=` + JSON.stringify(await evl(
        "[...document.querySelectorAll('a')].map(a=>a.getAttribute('href')).filter(h=>h&&h.includes('studio'))")));
    await waitFor(
      "location.pathname === '/studio'",
      30_000,
      "client navigation reaches /studio",
    );
    await waitFor(
      "[...document.querySelectorAll('button[role=\"tab\"]')].some(b => /^(statistieken|analytics|statistiques|statistiken)$/i.test(b.getAttribute('aria-label') || b.textContent.trim()))",
      60_000,
      "studio renders analytics tab after profile load",
    );
    // Logged-in profile Select (live /studio crash 2026-12-20):
    // opening it mounts Radix SelectViewport's <style>; unpatched
    // that is a dangerouslySetInnerHTML TrustedHTML throw.
    await waitFor(
      "Boolean(document.querySelector('[role=combobox]'))",
      30_000,
      "studio renders profile combobox",
    );
    const profileSelect = await evl(
      `const cs=[...document.querySelectorAll('[role=combobox]')];
       const c=cs.find(x=>/geverifieerd|verified|vérifié|verifiziert/i.test(x.textContent)) || cs[0];
       if(c){c.click(); true} else false`,
    );
    await waitFor(
      "Boolean(document.querySelector('[role=listbox]'))",
      10_000,
      "studio profile Select opens listbox",
    );
    const viewportStyle = await evl(
      "[...document.querySelectorAll('style')].some(s => s.textContent.includes('[data-radix-select-viewport]'))",
    );
    check(
      "studio profile Select opens under TT/CSP (patched viewport style)",
      profileSelect === true && viewportStyle === true,
      `click=${JSON.stringify(profileSelect)} style=${JSON.stringify(viewportStyle)}`,
    );
    await evl("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true})), true");
    await sleep(500);
    const analyticsTab = await evl(
      `const b=[...document.querySelectorAll('button[role="tab"]')]
         .find(x=>/^(statistieken|analytics|statistiques|statistiken)$/i.test(x.getAttribute('aria-label')||x.textContent.trim()));
       if(b){b.click(); true} else false`,
    );
    check("studio analytics tab present and clicked", analyticsTab === true);
    await waitFor(
      "Boolean(document.querySelector('.recharts-surface .recharts-area-area'))",
      30_000,
      "recharts area chart draws in studio analytics",
    );
    const area = await evl(
      `(() => { const p=document.querySelector('.recharts-surface .recharts-area-area');
        const dots=document.querySelectorAll('.recharts-surface .recharts-area-dot, .recharts-surface circle').length;
        return { pathLength: p ? (p.getAttribute('d')||'').length : 0, dots,
                 text: document.body.innerText.slice(0,200) }; })()`,
    );
    check(
      "recharts area path carries seeded scan series",
      Boolean(area && area.pathLength > 50),
      JSON.stringify(area),
    );
    // Tooltip on hover: recharts mounts it client-side; a TT/style
    // sink there would surface as an exception in the final verdict.
    await evl(
      `(() => { const el=document.querySelector('.recharts-wrapper');
        if(!el) return false;
        const r=el.getBoundingClientRect();
        for (const type of ['mouseover','mousemove']) {
          el.dispatchEvent(new MouseEvent(type,{bubbles:true,
            clientX:r.left+r.width/2, clientY:r.top+r.height/2}));
        }
        return true; })()`,
    );
    await sleep(1500);
    const tooltip = await evl(
      "const t=document.querySelector('.recharts-tooltip-wrapper'); Boolean(t && t.textContent.trim().length > 0)",
    );
    check("recharts tooltip renders seeded values on hover", tooltip === true);
  }

  // 3. OAuth authorize page.
  await send("Page.navigate", {
    url: `${base}/oauth/authorize?client_id=e2e-gate&response_type=code&redirect_uri=${encodeURIComponent(base + "/")}&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256`,
  });
  await sleep(6000);
  check("oauth authorize page loads", Boolean(await evl("document.body.innerText.length > 0")));

  // 4. Former identity-policy surfaces, TT enforced, client navigation.
  // The CSP on the wire names exactly one policy: rout-worker. An
  // identity createHTML policy reappearing here means a sink was
  // blessed instead of removed.
  const csp = await evl(
    "fetch('/').then(r => r.headers.get('content-security-policy') || '')",
  );
  check(
    "served CSP trusted-types is exactly [rout-worker]",
    /trusted-types rout-worker(;|$)/.test(csp || "") &&
      (csp || "").includes("require-trusted-types-for 'script'"),
    (csp || "").split("; ").find((d) => d.startsWith("trusted-types")) || "(missing)",
  );

  // The admin host (--expect-x-robots) serves no public surfaces:
  // gateway/studio/developers/docs redirect to sign-in there, so the
  // former-sink checks below run only on the public host. The CSP
  // check above and the zero-error verdict still cover both hosts.
  if (expectXRobots) {
    check("public former-sink surfaces skipped on admin host", true);
  } else {
  // Gateway: full load, then the frame library in the QR studio.
  await send("Page.navigate", { url: `${base}/` });
  await waitFor(
    "document.body.innerText.length > 0 && document.querySelectorAll('svg').length > 0",
    30_000,
    "gateway renders with SVG artwork",
  );
  await sleep(3000); // hydration
  check(
    "gateway JSON-LD is a head script, not a React-tree sink",
    (await evl(
      "Boolean(document.head.querySelector('script[type=\"application/ld+json\"]'))",
    )) === true,
  );
  // QR studio (public): open the frame accordion and pick a frame.
  // The grid thumbnails and the framed preview are generator SVG
  // rendered as React elements; under the old identity policy this
  // was innerHTML. The studio also exercises qr-code-styling and
  // Radix Select, whose library HTML sinks broke under TT.
  await send("Page.navigate", { url: `${base}/studio?mode=qr` });
  await waitFor(
    "Boolean(document.querySelector('[data-qr-container]'))",
    30_000,
    "QR studio renders",
  );
  await sleep(3000); // hydration
  const frameTabClicked = await evl(
    "[...document.querySelectorAll('button')].find(b => /^(kader|frame|rahmen|cadre)$/i.test(b.textContent.trim()))?.click(), true",
  );
  await sleep(1500);
  const frameThumbs = await evl(
    "document.querySelectorAll('button svg[viewBox=\"0 0 400 500\"]').length",
  );
  check(
    "frame library thumbnails render as React SVG",
    frameTabClicked === true && frameThumbs > 0,
    `thumbnails=${frameThumbs}`,
  );
  if (frameThumbs > 0) {
    await evl(
      "document.querySelector('button svg[viewBox=\"0 0 400 500\"]')?.closest('button')?.click(), true",
    );
    await sleep(1500);
    const framed = await evl(
      "document.querySelectorAll('[data-qr-container] svg[viewBox=\"0 0 400 500\"]').length",
    );
    check("framed QR preview renders as React SVG", framed > 0, `framed=${framed}`);
  }

  // Opening a Radix Select mounts its viewport <style>: the patched
  // package renders that CSS as a text child with our CSP nonce.
  // Unpatched, this was a dangerouslySetInnerHTML TrustedHTML crash.
  const combobox = await evl(
    "const c=document.querySelector('[role=combobox]'); if(c){c.click(); true} else false",
  );
  await sleep(2000);
  check(
    "Radix Select opens under TT/CSP (patched viewport style)",
    combobox === true &&
      (await evl("document.querySelectorAll('[role=listbox]').length")) > 0,
  );
  await evl("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true})), true");
  await sleep(500);

  // Client-side navigation to /developers (button-kit preview) when
  // the gateway links there; full navigation otherwise. Either way the
  // preview buttons must exist and carry the logo as SVG elements.
  const devLink = await evl(
    "const a=document.querySelector('a[href=\"/developers\"]'); if(a){a.click(); true} else false",
  );
  if (!devLink) await send("Page.navigate", { url: `${base}/developers` });
  await waitFor(
    "location.pathname === '/developers' && document.querySelectorAll('button.rout-button').length >= 2",
    30_000,
    "developers button-kit previews render",
  );
  check(
    "button-kit preview logo is React SVG, label present",
    (await evl(
      "[...document.querySelectorAll('button.rout-button')].every(b => b.querySelector('svg path') && b.textContent.trim().length > 0)",
    )) === true,
  );

  // Docs code block: Shiki tokens as React text. The highlighted pre
  // must appear (codeToTokens is async) with token spans whose text
  // is the source code, and no style attributes anywhere in it.
  await send("Page.navigate", { url: `${base}/dev/credentials-api` });
  await waitFor(
    "Boolean(document.querySelector('.docs-code pre.shiki'))",
    30_000,
    "docs Shiki code block renders from tokens",
  );
  check(
    "Shiki tokens carry text and CSSOM theme variables",
    (await evl(
      "const pre=document.querySelector('.docs-code pre.shiki'); const token=pre?.querySelector('span[class*=rshiki-]'); Boolean(pre && token && pre.textContent.trim().length > 0 && getComputedStyle(token).getPropertyValue('--shiki-light').trim())",
    )) === true,
  );

  // Client navigation back home: the original TrustedHTML crash was
  // 404 -> home -> / inside the SPA, invisible on full loads.
  const homeLink = await evl(
    "const a=document.querySelector('a[href=\"/\"]'); if(a){a.click(); true} else false",
  );
  if (homeLink) {
    await waitFor(
      "location.pathname === '/' && document.body.innerText.length > 0",
      30_000,
      "client navigation back to gateway renders",
    );
    await sleep(2000);
  }

  }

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
  let currentPage = "";
  for (const e of events) {
    if (e.method === "Page.frameNavigated" && !e.params.frame.parentId) {
      currentPage = e.params.frame.url;
    }
    if (e.method === "Page.navigatedWithinDocument") {
      currentPage = e.params.url;
    }
    if (e.method === "Log.entryAdded" && e.params.entry.level === "error") {
      const text = e.params.entry.text || "";
      if (SECURITY_TEXT.test(text)) securityErrors.push(text);
      if (ENCLAVE_TEXT.test(text)) enclaveSignals.push(text);
    }
    if (e.method === "Runtime.consoleAPICalled" && e.params.type === "error") {
      const text = (e.params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
      if (ENCLAVE_TEXT.test(text)) enclaveSignals.push(text);
      notes.push(`console-error ${currentPage} :: ${text.slice(0, 200)}`);
    }
    if (e.method === "Runtime.exceptionThrown") {
      const text =
        e.params.exceptionDetails?.exception?.description || e.params.exceptionDetails?.text || "";
      const frames = (e.params.exceptionDetails?.stackTrace?.callFrames || [])
        .slice(0, 12)
        .map((f) => `${f.functionName || "?"}@${(f.url || "").split("/").pop()}:${f.lineNumber}`)
        .join(" <- ");
      exceptions.push(`${currentPage} :: ${frames ? `${text.split("\n")[0]} [${frames}]` : text}`);
      if (SECURITY_TEXT.test(text)) securityErrors.push(text);
      if (ENCLAVE_TEXT.test(text)) enclaveSignals.push(text);
    }
    if (e.method === "Network.requestWillBeSent") {
      requestUrls.set(e.params.requestId, e.params.request.url);
      if (e.params.request.url.includes("/_serverFn/")) {
        const frames = (e.params.initiator?.stack?.callFrames || [])
          .slice(0, 6)
          .map((f) => `${f.functionName || "?"}@${(f.url || "").split("/").pop()}`)
          .join(" <- ");
        notes.push(`serverFn ${currentPage} ${e.params.request.url.split("/_serverFn/")[1]?.slice(0, 12)} [${frames}] post=${(e.params.request.postData || "").slice(0, 400)}`);
      }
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
    exceptions.join(" | ").slice(0, 2000),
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
  // Status/headers come from the Fetch response-stage capture above
  // (real browser response), falling back to Network.responseReceived
  // if the browser ever reports the worker script there.
  const cryptoWorker = cryptoWorkerFetchResponse || cryptoWorkerResponses[0];
  check(
    "magic-link proof produced without fetching the crypto-enclave worker",
    !cryptoWorker && cryptoWorkerRequests.length === 0,
    cryptoWorker
      ? `unexpected fetch: ${new URL(cryptoWorker.url).pathname}`
      : "no /assets/crypto.worker-<hash>.js request/response seen",
  );
  check(
    "no enclave error signal during auth flows",
    enclaveSignals.length === 0,
    enclaveSignals.join(" | ").slice(0, 300),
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
  if (cryptoWorker?.headerCounts) {
    for (const name of [
      "cross-origin-embedder-policy",
      "cross-origin-opener-policy",
      "cross-origin-resource-policy",
      "content-security-policy",
      "x-content-type-options",
      "referrer-policy",
    ]) {
      check(
        `crypto-enclave worker ${name} exactly once on the wire`,
        cryptoWorker.headerCounts[name] === 1,
        `count=${cryptoWorker.headerCounts[name] ?? 0}`,
      );
    }
  }
  // No else: with the enclave decoupled from sign-in there is normally
  // no crypto-worker response to count headers on. The header checks
  // above run only if it was fetched despite the decoupling check.
  if (expectXRobots) {
    check(
      "admin document x-robots-tag exactly once on the wire",
      documentHeaderCounts?.["x-robots-tag"] === 1,
      `count=${documentHeaderCounts?.["x-robots-tag"] ?? 0}`,
    );
  }
  // Decoupled identity hash: the intercepted magic-link proof was
  // produced after takeProof(email) resolved the identity hash on
  // crypto.subtle and the PoW worker solved — with the enclave never
  // fetched (checked above).
  check(
    "identity hash -> proof header without enclave roundtrip",
    (Boolean(magicLinkProof) || Boolean(realMailEmail)) && !cryptoWorker,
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
