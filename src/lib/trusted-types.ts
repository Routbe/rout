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
