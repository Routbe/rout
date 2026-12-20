// @vitest-environment node
/**
 * Code-zero vendor gate (audit §8.1): no functional dependency on the
 * former hosting vendor may re-enter code, build config or infra.
 *
 * Scope, stated honestly: this scans executable/config surfaces
 * (src, scripts, infra, deploy, worker, package.json, vite.config.ts,
 * Caddyfile) for functional hooks — env names, build presets/scripts,
 * vendor DNS targets, vendor request-context, vendor geo headers.
 * Historical prose in docs/ and comments is not a dependency and is
 * out of scope. Two defensive mentions are allowlisted by construction
 * of the patterns: stripping/ignoring the vendor forwarding header
 * (x-vercel-forwarded-for) must stay, or a visitor could spoof it;
 * rejecting *.vercel.app hosts in tests must stay.
 */
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { nitroTarget } from "../../scripts/nitro-target";
import { DOMAIN_CNAME_TARGET } from "@/lib/domain-targets";

const FORBIDDEN: Array<[string, RegExp]> = [
  ["vendor env", /\bVERCEL(_ENV|_URL|_REGION)?\b/],
  ["vendor build script/preset", /build:vercel|NITRO_PRESET\s*=\s*vercel|preset:\s*["']vercel["']|["']vercel["']\s*:\s*\{/],
  ["vendor config file", /vercel\.json|\.vercel\/output/],
  ["vendor DNS target", /cname\.vercel-dns\.com|links\.rout\.app|185\.158\.133\.1/],
  ["vendor request context", /@vercel\//],
  ["vendor geo header read", /x-vercel-ip-(country|city|region)/],
  ["vendor forwarded-for trust", /\[\s*["']x-real-ip["']\s*,\s*["']x-vercel-forwarded-for["']\s*\]/],
];

function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* walk(path);
    else if (/\.(ts|tsx|js|mjs|json|yml|yaml|py|sh|toml)$/.test(name) || name === "Caddyfile") yield path;
  }
}

describe("code-zero vendor gate", () => {
  it("no functional vendor hook in code, build config or infra", () => {
    const offenders: string[] = [];
    const files = [
      ...walk("src"), ...walk("scripts"), ...walk("infra"), ...walk("deploy"), ...walk("worker"),
      "package.json", "vite.config.ts", "Caddyfile",
    ].filter((f) => !f.endsWith("code-zero-vendor-gate.test.ts"));
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      for (const [label, re] of FORBIDDEN) {
        // Test fixtures may name the forbidden thing to prove rejection
        // (e.g. lookalike CNAME targets); production code may not.
        if (file.endsWith(".test.ts") && label === "vendor DNS target") continue;
        if (re.test(text)) offenders.push(`${file}: ${label}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("vendor config file is gone and the build refuses a vendor preset", () => {
    expect(existsSync("vercel.json")).toBe(false);
    expect(nitroTarget({}).preset).toBe("node-server");
    expect(nitroTarget({ NITRO_PRESET: "node-server" }).preset).toBe("node-server");
    expect(() => nitroTarget({ NITRO_PRESET: "vercel" })).toThrow(/only build target/);
    expect(() => nitroTarget({ NITRO_PRESET: "cloudflare" })).toThrow(/only build target/);
    const pkg = JSON.parse(readFileSync("package.json", "utf8")) as { scripts: Record<string, string> };
    expect(Object.keys(pkg.scripts).some((s) => s.includes("vercel"))).toBe(false);
  });

  it("custom domains point at the own edge, exactly", () => {
    expect(DOMAIN_CNAME_TARGET).toBe("edge.rout.be");
  });
});
