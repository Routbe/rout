// @vitest-environment node
import { readdirSync, readFileSync } from "node:fs";
import { compile } from "@mdx-js/mdx";
import remarkFrontmatter from "remark-frontmatter";
import remarkMdxFrontmatter from "remark-mdx-frontmatter";
import { parse } from "yaml";
import { afterAll, beforeAll, expect, it } from "vitest";
import { createServer, type ViteDevServer } from "vite";

it("every bundled MDX article has the required frontmatter and compiles with global React components", async () => {
  for (const category of ["about", "info", "dev", "safety"]) {
    for (const file of readdirSync(`src/content/${category}`)) {
      const source = readFileSync(`src/content/${category}/${file}`, "utf8");
      const block = /^---\n([\s\S]*?)\n---/.exec(source)?.[1];
      if (!block) throw new Error(`Missing frontmatter ${file}`);
      const metadata = parse(block);
      expect(metadata.category).toBe(category);
      expect(metadata.title.length).toBeGreaterThan(0);
      expect(metadata.description.length).toBeGreaterThan(0);
      expect(metadata.last_updated).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(metadata.ai_ready).toBe(true);
      await compile(source, { providerImportSource: "@mdx-js/react", remarkPlugins: [remarkFrontmatter, remarkMdxFrontmatter] });
    }
  }
}, 30_000);
// Headless CI has no separately running app, so this file starts its own
// ephemeral Vite server (OS-assigned port) and tests the real HTTP routes
// against it. No fixed port, so parallel test workers cannot collide.
let server: ViteDevServer | undefined;
let baseUrl = "";

beforeAll(async () => {
  server = await createServer({
    configFile: "vite.config.ts",
    logLevel: "error",
    server: { host: "127.0.0.1", port: 0, strictPort: false },
  });
  await server.listen();
  const address = server.httpServer?.address();
  if (!address || typeof address === "string") throw new Error("Docs test server did not bind a TCP port");
  baseUrl = `http://127.0.0.1:${address.port}`;
  // Warm the dev SSR pipeline inside the hook budget so the per-route tests
  // below measure routing, not first-request compilation under parallel load.
  const warmup = await fetch(`${baseUrl}/about`);
  await warmup.text();
  if (warmup.status !== 200) throw new Error(`Docs test warmup /about returned HTTP ${warmup.status}`);
}, 120_000);

afterAll(async () => {
  await server?.close();
}, 120_000);

for (const pillar of ["about", "info", "dev", "safety"]) {
  it(`/${pillar} returns HTTP 200 from the running app`, async () => {
    const response = await fetch(`${baseUrl}/${pillar}`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
  }, 30_000);
}