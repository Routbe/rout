// @vitest-environment node
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";

/**
 * Ratchet for the style-src-attr residual: inline React style attributes
 * outside auth/secure documents. The count may only go down; auth/secure
 * components must stay at zero (their CSP is style-src-attr 'none').
 * Baseline measured 2026-12-13 after RoutLogo/BrandLoader/SecondFactorStep
 * moved to Tailwind classes and stylesheet masks: 285 sites (was 289).
 */
const BASELINE = 285;
const AUTH_SURFACE_FILES = [
  "src/components/RoutLogo.tsx",
  "src/components/BrandLoader.tsx",
  "src/components/auth/SecondFactorStep.tsx",
  "src/components/Altcha.tsx",
  "src/components/imported-pages/AuthNeon.tsx",
];

function tsxFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory()
      ? tsxFiles(path)
      : path.endsWith(".tsx")
        ? [path]
        : [];
  });
}

it("inline style attributes only shrink, and auth surfaces have none", () => {
  let total = 0;
  for (const file of tsxFiles("src")) {
    total += readFileSync(file, "utf8").split("style={{").length - 1;
  }
  expect(total).toBeLessThanOrEqual(BASELINE);
  for (const file of AUTH_SURFACE_FILES) {
    expect(readFileSync(file, "utf8"), file).not.toContain("style={{");
  }
});

it("no inline <style> elements without a CSP nonce", () => {
  for (const file of tsxFiles("src")) {
    const source = readFileSync(file, "utf8");
    for (const match of source.matchAll(/<style(\s[^>]*)?>/g)) {
      expect(match[1] ?? "", file).toContain("nonce");
    }
  }
});
