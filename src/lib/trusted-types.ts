/**
 * Trusted Types policies (CSP: require-trusted-types-for 'script').
 *
 * Named policies are only for content this codebase generates itself
 * (QR/frame SVG, chart CSS, Shiki-highlighted code, button previews) where
 * every interpolated value is escaped or numeric at the source. Everything
 * else falls into the default policy, which sanitizes HTML through the
 * strict allowlist sanitizer, allows script URLs only same-origin or
 * Stripe.js, and neutralizes string-to-script sinks. That keeps unknown
 * third-party innerHTML sinks from becoming XSS while the reporting
 * endpoint inventories them (docs/security/BROWSER-HARDENING.md).
 */
import { sanitizeForwardedHtml } from "@/lib/security/sanitize-html";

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
        created = null; // Already created (HMR / double bundle): sinks fall back to default policy.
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

const SCRIPT_URL_ALLOWLIST = ["https://js.stripe.com"];

export function isAllowedScriptUrl(input: string, origin: string): boolean {
  try {
    const url = new URL(input, origin);
    return url.origin === origin || SCRIPT_URL_ALLOWLIST.includes(url.origin);
  } catch {
    return false;
  }
}

let defaultInstalled = false;

/** Install the sanitizing default policy once, before hydration sinks run. */
export function installDefaultTrustedTypesPolicy(): void {
  if (defaultInstalled || typeof window === "undefined") return;
  defaultInstalled = true;
  policy("default", {
    createHTML: (input) => sanitizeForwardedHtml(input),
    createScript: () => "",
    createScriptURL: (input) => {
      if (!isAllowedScriptUrl(input, window.location.origin)) {
        throw new TypeError(
          `Blocked script URL by Trusted Types default policy: ${new URL(input, window.location.origin).origin}`,
        );
      }
      return input;
    },
  });
}
