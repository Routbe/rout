/**
 * Trusted Types policies (CSP: require-trusted-types-for 'script').
 *
 * Named policies are only for content this codebase generates itself
 * (QR/frame SVG, chart CSS, Shiki-highlighted code, button previews) where
 * every interpolated value is escaped or numeric at the source. There is
 * deliberately NO default policy and no createScript anywhere: a catch-all
 * would hollow Trusted Types out into security theatre. Dynamic script
 * sinks are removed at the source instead (Zod runs jitless, see
 * src/lib/zod-jitless.ts); any unknown sink fails closed and reports to
 * the zero-leak reporting endpoint.
 *
 * The one createScriptURL policy (`rout-worker`) exists because the Worker
 * constructor is a TrustedScriptURL sink: under
 * `require-trusted-types-for 'script'` a plain string/URL throws, which
 * silently killed every worker (crypto enclave, proof-of-work, QR,
 * physics, pdf.js) on the first user interaction after #67 — page loads
 * looked clean because workers start lazily. The policy is an exact-match
 * allowlist of this app's own worker paths on the same origin; anything
 * else throws inside the policy and the worker never starts.
 */

interface TrustedTypePolicy {
  createHTML(input: string): unknown;
  createScript(input: string): unknown;
  createScriptURL(input: string): unknown;
}

interface TrustedTypesFactory {
  createPolicy(
    name: string,
    rules: Partial<
      Record<"createHTML" | "createScript" | "createScriptURL", (input: string) => string>
    >,
  ): TrustedTypePolicy;
}

function factory(): TrustedTypesFactory | null {
  if (typeof window === "undefined") return null;
  const tt = (window as unknown as { trustedTypes?: TrustedTypesFactory }).trustedTypes;
  return tt ?? null;
}

const policies = new Map<string, TrustedTypePolicy | null>();

function policy(
  name: string,
  rules: Parameters<TrustedTypesFactory["createPolicy"]>[1],
): TrustedTypePolicy | null {
  if (!policies.has(name)) {
    const tt = factory();
    let created: TrustedTypePolicy | null = null;
    if (tt) {
      try {
        created = tt.createPolicy(name, rules);
      } catch {
        created = null; // Already created (HMR / double bundle).
      }
    }
    policies.set(name, created);
  }
  return policies.get(name) ?? null;
}

const identity = (input: string) => input;

/** Code-generated SVG markup (QR matrices, frames, debug overlays). */
export function trustedSvg(html: string): string {
  return (policy("rout-svg", { createHTML: identity })?.createHTML(html) as string) ?? html;
}

/** Code-generated CSS text (chart theme variables). */
export function trustedStyle(css: string): string {
  return (policy("rout-style", { createHTML: identity })?.createHTML(css) as string) ?? css;
}

/** Shiki-highlighted code HTML (highlighter escapes the source code). */
export function trustedCode(html: string): string {
  return (policy("rout-code", { createHTML: identity })?.createHTML(html) as string) ?? html;
}

/** Code-generated button/embed preview HTML with escaped labels. */
export function trustedPreview(html: string): string {
  return (policy("rout-preview", { createHTML: identity })?.createHTML(html) as string) ?? html;
}

/**
 * Exact worker paths this app may start. The proof-of-work worker lives at
 * one fixed path; the bundled workers are Vite content-hashed assets, so
 * the hash segment is the only variable part and the basename must match
 * exactly. Dev-server module paths are listed literally. No query string,
 * no fragment, no other origin, no blob:/data: — ever.
 */
const WORKER_PATH_PATTERNS: readonly RegExp[] = [
  /^\/workers\/rout-pow\.js$/,
  /^\/assets\/(?:crypto|qr|physics)\.worker-[A-Za-z0-9_-]+\.js$/,
  /^\/assets\/pdf\.worker\.min-[A-Za-z0-9_-]+\.mjs$/,
  /^\/src\/lib\/crypto-enclave\/crypto\.worker\.ts$/,
  /^\/src\/lib\/qr\.worker\.ts$/,
  /^\/src\/lib\/visit-fx\/physics\.worker\.ts$/,
];

/** Pure allowlist check, exported for tests. `origin` is the page origin. */
export function isAllowedWorkerUrl(input: string, origin: string): boolean {
  let url: URL;
  try {
    url = new URL(input, origin);
  } catch {
    return false;
  }
  if (url.origin !== origin) return false;
  if (url.search || url.hash) return false;
  return WORKER_PATH_PATTERNS.some((re) => re.test(url.pathname));
}

function workerScriptUrl(input: string): string {
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  if (!origin || !isAllowedWorkerUrl(input, origin)) {
    throw new TypeError(`worker URL not allowlisted: ${input}`);
  }
  return new URL(input, origin).href;
}

/**
 * TrustedScriptURL for `new Worker(...)`. Throws for anything outside the
 * exact allowlist above. In browsers without Trusted Types the validated
 * URL string is returned as-is (the allowlist still applies).
 */
export function trustedWorkerUrl(url: URL | string): string {
  const input = typeof url === "string" ? url : url.href;
  const validated = workerScriptUrl(input);
  const created = policy("rout-worker", { createScriptURL: workerScriptUrl })?.createScriptURL(
    validated,
  );
  return (created as string) ?? validated;
}
