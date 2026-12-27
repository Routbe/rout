// Explicit Vite configuration for ROUT. This replaces the former managed
// config wrapper: every plugin and option below is owned by this repository.
//
// Plugin order mirrors the previous build: Tailwind, tsconfig paths,
// TanStack Start, Nitro (production builds only), React, then the ROUT
// additions (MDX compilation and the docs catalog virtual module built from
// src/content/**/*.mdx).
//
// Never set ssr.external or resolve.external: the Worker has no runtime
// module resolution, so the build fails. Never add compression
// (compressPublicAssets, vite-plugin-compression): hosting already
// compresses at the edge.
import { defineConfig, loadEnv } from "vite";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import viteReact from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import tsConfigPaths from "vite-tsconfig-paths";
import { nitro } from "nitro/vite";
import mdx from "@mdx-js/rollup";
import remarkFrontmatter from "remark-frontmatter";
import remarkGfm from "remark-gfm";
import remarkMdxFrontmatter from "remark-mdx-frontmatter";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { Plugin, ViteDevServer } from "vite";
import { nitroTarget } from "./scripts/nitro-target";
import { buildMode, isAdminShellSpecifier, routeIgnorePattern } from "./src/lib/app-mode-routes";
import {
  assertCiHarFixtureBuildAllowed,
  ciHarFixtureBuild,
  isCiHarFixtureSpecifier,
} from "./src/lib/ci-har-fixture-fence";

// The catalog is imported by both the browser and the SSR environment; a stale
// SSR copy kept serving old page titles until the dev server restarted.
function invalidateDocsCatalog(server: ViteDevServer) {
  const graphs = [server.moduleGraph, ...Object.values(server.environments ?? {}).map((env) => env.moduleGraph)];
  for (const graph of graphs) {
    const catalog = graph.getModuleById("\0virtual:rout-docs");
    if (catalog) graph.invalidateModule(catalog as never);
  }
  server.ws.send({ type: "full-reload" });
}

const docsCatalogPlugin: Plugin = {
  name: "rout-docs-catalog",
  configureServer(server) {
    const refresh = (file: string) => {
      if (!file.includes("/src/content/") || !file.endsWith(".mdx")) return;
      invalidateDocsCatalog(server);
    };
    server.watcher.on("add", refresh);
    server.watcher.on("unlink", refresh);
  },
  handleHotUpdate({ file, server }) {
    if (!file.includes("/src/content/") || !file.endsWith(".mdx")) return;
    invalidateDocsCatalog(server);
  },
  resolveId(id: string) {
    if (id === "virtual:rout-docs") return "\0virtual:rout-docs";
  },
  load(id: string) {
    if (id !== "\0virtual:rout-docs") return;
    const sources: Record<string, string> = {};
    const visit = (dir: string, relative = "") => {
      // Sorted by code point: readdir order is filesystem-dependent and
      // would leak into the bundle bytes (reproducible builds).
      const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
        a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
      );
      for (const entry of entries) {
        const name = `${relative}${entry.name}`;
        if (entry.isDirectory()) visit(resolve(dir, entry.name), `${name}/`);
        else if (name.endsWith(".mdx"))
          sources[`/src/content/${name}`] = readFileSync(resolve(dir, entry.name), "utf8");
      }
    };
    visit(resolve("src/content"));
    return `export default ${JSON.stringify(sources)}`;
  },
};

export default defineConfig(({ command, mode }) => {
  const isDevBuild = command === "build" && mode === "development";
  const pinnedMode = buildMode(process.env);

  // Build-time workspace boundary (incremental step toward the ADR-14
  // apps/public|id|admin split): in a public build the admin shell
  // resolves to an empty stub, so no admin component, route or server
  // function reachable only through it can enter the public bundle.
  // The stub source deliberately contains no admin marker strings;
  // scripts/check-bundle-leak.ts verifies the built output.
  const adminShellExclusion: Plugin = {
    name: "rout-admin-shell-exclusion",
    enforce: "pre",
    resolveId(id: string) {
      if (pinnedMode === "public" && isAdminShellSpecifier(id)) return "\0rout-shell-stub";
    },
    load(id: string) {
      if (id !== "\0rout-shell-stub") return;
      return [
        'import { createElement, Fragment } from "react";',
        "export default function ShellStub({ children }) {",
        "  return createElement(Fragment, null, children);",
        "}",
      ].join("\n");
    },
  };

  // Compile-time fence for the CI HAR fixture: the seeded-session
  // fixture module resolves to an inert stub in every build that was
  // not explicitly started as a CI fixture build, so its code and
  // marker strings physically cannot enter a production bundle. A
  // fixture build outside CI is refused outright. The HAR workflow
  // greps dist both ways (marker absent, then present).
  assertCiHarFixtureBuildAllowed(process.env);
  const harFixture = ciHarFixtureBuild(process.env);
  const ciHarFixtureExclusion: Plugin = {
    name: "rout-ci-har-fixture-exclusion",
    enforce: "pre",
    resolveId(id: string) {
      if (!harFixture && isCiHarFixtureSpecifier(id)) return "\0rout-ci-har-fixture-stub";
    },
    load(id: string) {
      if (id !== "\0rout-ci-har-fixture-stub") return;
      return [
        "export async function ciHarFixtureUser() { return null; }",
        "export async function ciHarFixtureVault() { return null; }",
      ].join("\n");
    },
  };

  // VITE_* variables are inlined at build time, exactly as before.
  const envDefine: Record<string, string> = {};
  for (const [key, value] of Object.entries(loadEnv(mode, process.cwd(), "VITE_"))) {
    envDefine[`import.meta.env.${key}`] = JSON.stringify(value);
  }

  return {
    define: envDefine,
    ...(isDevBuild
      ? {
          environments: { client: { define: { "process.env.NODE_ENV": JSON.stringify("development") } } },
          esbuild: { keepNames: true },
        }
      : {}),
    css: { transformer: "lightningcss" },
    resolve: {
      alias: { "@": `${process.cwd()}/src` },
      dedupe: [
        "react",
        "react-dom",
        "react/jsx-runtime",
        "react/jsx-dev-runtime",
        "@tanstack/react-query",
        "@tanstack/query-core",
      ],
    },
    optimizeDeps: {
      include: ["react", "react-dom", "react-dom/client", "react/jsx-runtime", "react/jsx-dev-runtime"],
      ignoreOutdatedRequests: true,
    },
    server: {
      host: "::",
      port: 8080,
      watch: { awaitWriteFinish: { stabilityThreshold: 1000, pollInterval: 100 } },
    },
    plugins: [
      adminShellExclusion,
      ciHarFixtureExclusion,
      tailwindcss(),
      tsConfigPaths({ projects: ["./tsconfig.json"] }),
      tanstackStart({
        // Build-time isolation: a public build contains zero admin routes,
        // an admin build only the portal + sign-in (no cron routes). The
        // pattern is unit-tested against the real route filenames.
        router: { routeFileIgnorePattern: routeIgnorePattern(pinnedMode) },
        importProtection: {
          behavior: "error",
          client: { files: ["**/server/**"], specifiers: ["server-only"] },
        },
        // Redirect TanStack Start's bundled server entry to src/server.ts
        // (our SSR error wrapper). Nitro/Vite builds from this.
        server: { entry: "server" },
      }),
      // Nitro runs on production builds only. The target comes from
      // scripts/nitro-target.ts: NITRO_PRESET wins, Vercel builds get the
      // vercel preset, and the default is a self-contained node-server
      // build in dist/. ROUT_SELFHOST_BUILD=true forces that node-server
      // preset explicitly.
      ...(command === "build"
        ? [
            // Self-host forces the node-server preset through the same
            // nitroTarget() so worker-asset header rules/plugins apply
            // identically on every target.
            nitro(
              nitroTarget(
                process.env["ROUT_SELFHOST_BUILD"] === "true"
                  ? { ...process.env, NITRO_PRESET: "node-server" }
                  : process.env,
              ),
            ),
          ]
        : []),
      viteReact(),
      docsCatalogPlugin,
      {
        enforce: "pre" as const,
        ...mdx({
          include: /\.mdx$/,
          providerImportSource: "@mdx-js/react",
          remarkPlugins: [remarkFrontmatter, remarkMdxFrontmatter, remarkGfm],
        }),
      },
    ],
  };
});
