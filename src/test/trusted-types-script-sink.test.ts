import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { GATEWAY_JSON_LD, gatewayJsonLdScripts } from "@/lib/gateway-json-ld";

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? files(p) : /\.tsx$/.test(p) ? [p] : [];
  });
}

/**
 * A <script> element with text children inside the React tree is a
 * TrustedHTML sink on client-side navigation: React assigns the text
 * through innerHTML and require-trusted-types-for 'script' (no default
 * policy) throws, crashing the page. SSR hides it. Structured data
 * belongs in route head().scripts (server-rendered into <head>), like
 * the knowledge graph and the gateway JSON-LD.
 *
 * The one exception is the document shell boot script in __root: it is
 * part of the server-rendered document itself and is never created by
 * client navigation.
 */
describe("trusted types script sinks", () => {
  it("no component renders a script element with children", () => {
    const offenders = files("src/components")
      .concat(files("src/routes"))
      .filter((f) => !f.endsWith("src/routes/__root.tsx") && !f.endsWith(".test.tsx"))
      .filter((f) => readFileSync(f, "utf8").toLowerCase().includes("<scr" + "ipt"));
    expect(offenders).toEqual([]);
  });

  it("gateway JSON-LD is head-script data, parseable and script-safe", () => {
    const scripts = gatewayJsonLdScripts();
    expect(scripts).toHaveLength(1);
    expect(scripts[0]!.type).toBe("application/ld+json");
    expect(scripts[0]!.children).not.toContain("</script");
    const parsed = JSON.parse(GATEWAY_JSON_LD) as { "@type": string }[];
    expect(parsed.map((entry) => entry["@type"])).toEqual([
      "SoftwareApplication",
      "FAQPage",
      "HowTo",
    ]);
  });
});
