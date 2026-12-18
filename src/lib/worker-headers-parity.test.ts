import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { nitroTarget } from "../../scripts/nitro-target";
import { isAllowedWorkerUrl } from "./trusted-types";

/**
 * Worker-header parity: one policy, five hand-maintained copies.
 *
 * A COEP `require-corp` document (login/auth/secure/admin) blocks a
 * same-origin worker whose response lacks COEP (ERR_BLOCKED_BY_RESPONSE),
 * and static worker assets bypass the app handler — so the isolation
 * headers are stamped by the Nitro response hook, Nitro route rules /
 * Vercel Build Output routes, the root Caddyfile and the
 * single-sovereign Caddyfile, while the TrustedScriptURL allowlist in
 * trusted-types.ts decides which worker paths may start at all. The
 * single-sovereign Caddyfile once lacked the worker blocks entirely
 * (the Nitro plugin comment claimed Caddy repeated them; on the live
 * stack it did not), leaving exactly one layer with no backstop and no
 * test. This suite pins every copy to the canonical values below: edit
 * one copy without the others and it fails.
 */

const WORKER_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'";
const PDF_WORKER_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none'";

const CANONICAL_HEADERS: Record<string, string> = {
  "content-security-policy": WORKER_CSP,
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};
const CANONICAL_PDF_HEADERS: Record<string, string> = {
  ...CANONICAL_HEADERS,
  "content-security-policy": PDF_WORKER_CSP,
};

const WORKERS_MATCHER = String.raw`^/assets/(crypto|qr|physics)\.worker-[^/]+\.js$`;
const PDF_WORKER_MATCHER = String.raw`^/assets/pdf\.worker\.min-[^/]+\.mjs$`;

const CADDYFILES = [
  "Caddyfile",
  "infra/single-sovereign/Caddyfile",
  "infra/single-sovereign/Caddyfile.internal",
] as const;

/** Extract `@name path_regexp <re>` + the following `header @name { ... }`. */
function caddyWorkerBlock(text: string, name: string, path: string) {
  const matcher = new RegExp(String.raw`@${name}\s+path_regexp\s+(\S+)`).exec(text);
  expect(matcher, `${path}: @${name} path_regexp matcher`).not.toBeNull();
  const block = new RegExp(String.raw`header\s+@${name}\s*\{([^}]*)\}`).exec(text);
  expect(block, `${path}: header @${name} block`).not.toBeNull();
  const headers: Record<string, string> = {};
  for (const line of (block?.[1] ?? "").split("\n")) {
    const m = /^\s*([A-Za-z-]+)\s+"([^"]*)"\s*$/.exec(line);
    if (m) headers[m[1].toLowerCase()] = m[2];
  }
  // defer = replace-at-write-time. Plain header ops run before
  // reverse_proxy copies upstream headers, duplicating every worker
  // header on the wire; duplicated COEP is invalid and blocks the
  // worker (enclave_crashed live 2026-12-18, PR #200 regression).
  const defer = /^\s*defer\s*$/m.test(block?.[1] ?? "");
  return { matcher: matcher?.[1] ?? "", headers, defer };
}

describe("worker header parity across every copy", () => {
  it("both Caddyfiles carry byte-identical worker matchers and headers", () => {
    for (const path of CADDYFILES) {
      const text = readFileSync(path, "utf8");
      const workers = caddyWorkerBlock(text, "workers", path);
      expect(workers.matcher, `${path} @workers matcher`).toBe(WORKERS_MATCHER);
      expect(workers.headers, `${path} @workers headers`).toEqual(CANONICAL_HEADERS);
      expect(workers.defer, `${path} @workers defer`).toBe(true);
      const pdf = caddyWorkerBlock(text, "pdfworker", path);
      expect(pdf.matcher, `${path} @pdfworker matcher`).toBe(PDF_WORKER_MATCHER);
      expect(pdf.headers, `${path} @pdfworker headers`).toEqual(CANONICAL_PDF_HEADERS);
      expect(pdf.defer, `${path} @pdfworker defer`).toBe(true);
    }
  });

  it("admin X-Robots-Tag is deferred (same duplication class)", () => {
    for (const path of [
      "infra/single-sovereign/Caddyfile",
      "infra/single-sovereign/Caddyfile.internal",
    ]) {
      const text = readFileSync(path, "utf8");
      expect(text, path).toMatch(
        /header \{\s*\n\s*defer\s*\n\s*X-Robots-Tag "noindex, nofollow, noarchive"/,
      );
      expect(text.match(/X-Robots-Tag/g), `${path} X-Robots copies`).toHaveLength(1);
    }
  });

  it("nitro route rules stamp the canonical headers on the same basenames", () => {
    const target = nitroTarget({}) as {
      routeRules: Record<string, { headers: Record<string, string> }>;
    };
    for (const route of [
      "/assets/crypto.worker-*.js",
      "/assets/qr.worker-*.js",
      "/assets/physics.worker-*.js",
    ]) {
      expect(target.routeRules[route]?.headers, route).toEqual(CANONICAL_HEADERS);
    }
    expect(target.routeRules["/assets/pdf.worker.min-*.mjs"]?.headers).toEqual(
      CANONICAL_PDF_HEADERS,
    );
  });

  it("the Nitro response-hook plugin carries the same CSPs, headers and path shapes", () => {
    const plugin = readFileSync("scripts/nitro-worker-headers-plugin.ts", "utf8");
    expect(plugin).toContain(`"${WORKER_CSP}"`);
    expect(plugin).toContain(`"${PDF_WORKER_CSP}"`);
    for (const [name, value] of Object.entries(CANONICAL_HEADERS)) {
      if (name === "content-security-policy") continue;
      expect(plugin, `plugin ${name}`).toContain(`res.headers.set("${name}", "${value}")`);
    }
    // Plugin path regexes: same basename shapes as the Caddy matchers
    // (non-capturing group spelling aside).
    expect(plugin).toContain(String.raw`/^\/assets\/(?:crypto|qr|physics)\.worker-[^/]+\.js$/`);
    expect(plugin).toContain(String.raw`/^\/assets\/pdf\.worker\.min-[^/]+\.mjs$/`);
  });

  it("Caddy/plugin matchers and the TrustedScriptURL allowlist agree on worker basenames", () => {
    const origin = "https://rout.be";
    const caddyWorkers = new RegExp(WORKERS_MATCHER);
    const caddyPdf = new RegExp(PDF_WORKER_MATCHER);
    const allowed = [
      "/assets/crypto.worker-DCt4jo6_.js",
      "/assets/qr.worker-BPD6nCoS.js",
      "/assets/physics.worker-By1I8jNF.js",
    ];
    for (const path of allowed) {
      expect(caddyWorkers.test(path), `caddy ${path}`).toBe(true);
      expect(isAllowedWorkerUrl(path, origin), `allowlist ${path}`).toBe(true);
    }
    expect(caddyPdf.test("/assets/pdf.worker.min-yatZIOMy.mjs")).toBe(true);
    expect(isAllowedWorkerUrl("/assets/pdf.worker.min-yatZIOMy.mjs", origin)).toBe(true);

    const refused = [
      "/assets/altcha.worker-abc123.js",
      "/assets/crypto.worker.js",
      "/assets/crypto.worker-abc123.js/extra",
      "/assets/pdf.worker-abc123.mjs",
      "/assets/crypto.worker-abc123.mjs",
      "/workers/crypto.worker-abc123.js",
    ];
    for (const path of refused) {
      expect(caddyWorkers.test(path) || caddyPdf.test(path), `caddy refuses ${path}`).toBe(false);
      expect(isAllowedWorkerUrl(path, origin), `allowlist refuses ${path}`).toBe(false);
    }
  });

  it("no copy weakens the policy: no blob:/data: workers, no COEP report-only", () => {
    for (const path of [...CADDYFILES, "scripts/nitro-worker-headers-plugin.ts"]) {
      const text = readFileSync(path, "utf8");
      expect(text, path).not.toContain("Cross-Origin-Embedder-Policy-Report-Only");
      expect(text, path).not.toMatch(/worker-src[^"\n]*(blob:|data:)/);
    }
  });
});
