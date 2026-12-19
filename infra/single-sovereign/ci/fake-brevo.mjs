#!/usr/bin/env node
/**
 * CI fake Brevo transactional endpoint. Captures each POST as one JSON
 * line (api-key presence/format only, payload as sent) so the boot e2e
 * can assert the real Brevo HTTPS payload shape and extract the
 * sign-in link/code. Never used in production: the bundle validator
 * forbids BREVO_ENDPOINT_OVERRIDE / ROUT_CI_FAKE_BREVO in prod env.
 */
import fs from "node:fs";
import http from "node:http";

const port = Number(process.env.FAKE_BREVO_PORT || 443);
const capture = process.env.FAKE_BREVO_CAPTURE || "/tmp/fake-brevo.jsonl";
fs.writeFileSync(capture, "");
const server = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    let payload = null;
    try { payload = JSON.parse(body); } catch {}
    const key = req.headers["api-key"] || "";
    fs.appendFileSync(capture, JSON.stringify({
      method: req.method, url: req.url,
      apiKeyFormatOk: /^xkeysib-[A-Za-z0-9]{16,}/.test(key),
      payload,
    }) + "\n");
    res.writeHead(201, { "content-type": "application/json" });
    res.end(JSON.stringify({ messageId: "ci-fake-brevo" }));
  });
});
server.listen(port, "0.0.0.0", () => console.log(`fake_brevo_listening ${port}`));
