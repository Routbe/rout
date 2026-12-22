// @vitest-environment node
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { buildContentSecurityPolicy, TRUSTED_TYPES_POLICIES } from "@/lib/security-headers";
import packageJson from "../../package.json";

/**
 * Zero-residue guard for Trusted Types identity policies.
 *
 * The four identity createHTML policies (rout-svg, rout-style,
 * rout-code, rout-preview) existed only to bless
 * dangerouslySetInnerHTML sinks. The sinks are gone at the source:
 * SVG previews render as React elements through an allowlist parser
 * (src/components/SvgMarkup.tsx), dynamic CSS is a <style> text child
 * or CSSOM, Shiki renders from tokens, the button preview is React
 * markup, and the debug overlay is React rects. The only policy left
 * is rout-worker, the exact-match createScriptURL allowlist the
 * Worker constructor requires.
 *
 * This test fails if an HTML sink or a createHTML/createScript policy
 * returns anywhere in src — comments naming the old sinks are fine,
 * code is not. A new sink needs a source fix, not a new policy.
 */
const FORBIDDEN = new Set([
  "dangerouslySetInnerHTML",
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "DOMParser",
  "createContextualFragment",
  "createHTML",
  "createScript",
]);

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory()
      ? sourceFiles(path)
      : /\.tsx?$/.test(path) && !/\.test\.tsx?$/.test(path)
        ? [path]
        : [];
  });
}

function scan(): string[] {
  const offenders: string[] = [];
  for (const file of sourceFiles("src")) {
    const source = readFileSync(file, "utf8");
    const sf = ts.createSourceFile(
      file,
      source,
      ts.ScriptTarget.Latest,
      true,
      file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
    );
    const visit = (node: ts.Node): void => {
      // Identifiers and property names in code — not comments, and not
      // string contents (the mastodon boot script legitimately names
      // createScriptURL inside a server-rendered script string).
      if (ts.isIdentifier(node) && FORBIDDEN.has(node.text)) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;
        offenders.push(`${file}:${line} ${node.text}`);
      }
      // document.write / document.writeln
      if (
        ts.isPropertyAccessExpression(node) &&
        (node.name.text === "write" || node.name.text === "writeln") &&
        node.expression.getText(sf) === "document"
      ) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;
        offenders.push(`${file}:${line} document.${node.name.text}`);
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return offenders;
}

describe("trusted types identity sinks", () => {
  it("no HTML sink or createHTML/createScript policy exists in src", () => {
    expect(scan()).toEqual([]);
  });

  it("the CSP policy list is exactly [rout-worker] on every surface", () => {
    expect(TRUSTED_TYPES_POLICIES).toEqual(["rout-worker"]);
    for (const path of ["/", "/login", "/studio", "/console/docs", "/secure/password"]) {
      const csp = buildContentSecurityPolicy(path, "nonce123");
      const directive = csp.split("; ").find((d) => d.startsWith("trusted-types"));
      expect(directive, path).toBe("trusted-types rout-worker");
      expect(csp, path).toContain("require-trusted-types-for 'script'");
    }
  });
  it("library HTML sinks stay patched out (Radix Select, TanStack Asset)", () => {
    // Radix Select's viewport <style> and TanStack Router's head
    // script/style assets used dangerouslySetInnerHTML: plain-string
    // TrustedHTML sinks that crash/block under TT enforcement on
    // Select open and on client navigation into a route with head
    // scripts. The bun patches render that text as React children.
    const patched = (packageJson as { patchedDependencies?: Record<string, string> })
      .patchedDependencies;
    expect(patched?.["@radix-ui/react-select@2.4.4"]).toBeTruthy();
    expect(patched?.["@tanstack/react-router@1.170.41"]).toBeTruthy();
    expect(patched?.["get-nonce@1.0.1"]).toBeTruthy();
    for (const patch of Object.values(patched ?? {})) {
      const text = readFileSync(patch, "utf8");
      const added = text
        .split("\n")
        .filter((line) => line.startsWith("+") && !line.startsWith("+++") && !/^\+\s*\/\//.test(line))
        .join("\n");
      expect(added, patch).not.toContain("dangerouslySetInnerHTML");
      expect(added, patch).not.toContain("innerHTML");
    }
  });

});
