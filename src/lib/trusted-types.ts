/**
 * Trusted Types (CSP: require-trusted-types-for 'script').
 *
 * Exactly one policy exists: `rout-worker`, an exact-match
 * createScriptURL allowlist for the Worker constructor, which is a
 * TrustedScriptURL sink — under `require-trusted-types-for 'script'`
 * a plain string/URL throws, which silently killed every worker
 * (crypto enclave, proof-of-work, QR, physics, pdf.js) on the first
 * user interaction after #67; page loads looked clean because workers
 * start lazily. Anything outside this app's own worker paths on the
 * same origin throws inside the policy and the worker never starts.
 *
 * There is deliberately NO createHTML/createScript policy at all. The
 * four former identity policies (rout-svg/rout-style/rout-code/
 * rout-preview) blessed dangerouslySetInnerHTML sinks; those sinks
 * are gone at the source instead — SVG previews render as React
 * elements through an allowlist parser (src/components/SvgMarkup.tsx),
 * dynamic CSS is a <style> text child / CSSOM, Shiki output renders
 * from tokens, and the button preview is React markup. A guard test
 * (src/test/trusted-types-identity-sinks.test.ts) fails if an HTML
 * sink or identity policy returns. Dynamic script sinks are likewise
 * removed at the source (Zod runs jitless, src/lib/zod-jitless.ts);
 * any unknown sink fails closed and reports to the zero-leak
 * reporting endpoint.
 */

interface TrustedTypePolicy {
  createScriptURL(input: string): unknown;
}

interface TrustedTypesFactory {
  createPolicy(
    name: string,
    rules: { createScriptURL: (input: string) => string },
  ): TrustedTypePolicy;
}

function factory(): TrustedTypesFactory | null {
  if (typeof window === "undefined") return null;
  const tt = (window as unknown as { trustedTypes?: TrustedTypesFactory }).trustedTypes;
  return tt ?? null;
}

/**
 * Created policies live in a document-global registry, not in module
 * state. The bundler may duplicate this tiny module across chunks (main
 * shell + lazy route chunk, public + admin shell); each copy would
 * otherwise hold its own Map, the second copy's createPolicy would throw
 * (CSP deliberately has no 'allow-duplicates'), and — in the old code —
 * that failure was cached as null and every wrapper silently returned a
 * plain string into a Trusted Types sink: innerHTML throws TrustedHTML
 * and `new Worker(plain)` throws, surfacing as enclave_unavailable.
 * Symbol.for makes every copy share one registry per document, so the
 * first copy's policy is reused and createPolicy runs once per name.
 */
const REGISTRY_KEY = Symbol.for("rout.trustedTypes");

type PolicyRegistry = Map<string, TrustedTypePolicy>;

/** Trusted Types is present but the named policy could not be obtained. */
export class TrustedTypesPolicyError extends Error {
  constructor(
    readonly policyName: string,
    cause: unknown,
  ) {
    super(`trusted_types_policy_unavailable:${policyName}`, { cause });
    this.name = "TrustedTypesPolicyError";
  }
}

function registry(): PolicyRegistry {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  const existing = holder[REGISTRY_KEY];
  if (existing instanceof Map) return existing as PolicyRegistry;
  const created: PolicyRegistry = new Map();
  holder[REGISTRY_KEY] = created;
  return created;
}

function isPolicy(value: unknown): value is TrustedTypePolicy {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return typeof candidate.createScriptURL === "function";
}

/**
 * The named policy, or null ONLY when Trusted Types is genuinely absent
 * (SSR, or a browser without window.trustedTypes) — the one case where a
 * plain string is not a sink violation. When Trusted Types IS present
 * but the policy cannot be created (name already taken by a foreign
 * creator in this document, e.g. an inline script), this throws a named
 * error instead of returning a plain string that would crash at the
 * sink with no attribution. Fail closed and visible.
 */
function policy(
  name: string,
  rules: Parameters<TrustedTypesFactory["createPolicy"]>[1],
): TrustedTypePolicy | null {
  const tt = factory();
  if (!tt) return null;
  const reg = registry();
  const existing = reg.get(name);
  if (existing !== undefined) {
    if (!isPolicy(existing)) {
      throw new TrustedTypesPolicyError(name, new TypeError("registry entry is not a policy"));
    }
    return existing;
  }
  let created: TrustedTypePolicy;
  try {
    created = tt.createPolicy(name, rules);
  } catch (err) {
    throw new TrustedTypesPolicyError(name, err);
  }
  if (!isPolicy(created)) {
    throw new TrustedTypesPolicyError(name, new TypeError("createPolicy returned no policy"));
  }
  reg.set(name, created);
  return created;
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
