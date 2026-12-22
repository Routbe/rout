// @vitest-environment node
/**
 * Source-level workspace boundary between the public app (rout.be) and
 * the admin portal (rout.dlp.li) — the incremental step toward the
 * ADR-14 apps/public|id|admin monorepo split, enforced on the current
 * layout. The bundle leak gate (scripts/bundle-leak-gate.ts) proves the
 * same boundary on the built output; this test fails earlier, at the
 * import that would cross it.
 *
 * Rule: a non-admin module must not import an admin-only module, and an
 * admin module must not import a public page/route module. The only
 * exceptions are the named server-side shared modules below (role
 * assertions, the service-role DB client, owner bootstrap) and the
 * root route's lazy admin-shell import, which vite.config.ts resolves
 * to an empty stub in public builds.
 *
 * A `.functions.ts` file is the sharp edge: importing it registers
 * every server function in it on that deployment. Public handlers that
 * shared a file with admin handlers were split out (role-probe,
 * platform-features, card-activation, and the *-admin.functions.ts
 * files); do not re-merge them.
 */
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { describe, expect, it } from "vitest";

/** Admin-only by path, plus admin-only handler files without "admin" in the name. */
const ADMIN_ONLY_FILES = new Set([
  "src/lib/auth/quarantine.functions.ts",
  "src/lib/email-test.functions.ts",
  "src/lib/env-health.functions.ts",
  "src/lib/integration-switches.functions.ts",
  "src/lib/sepa-review.functions.ts",
  "src/lib/verification-requests.functions.ts",
  // Dev-only preview route: excluded from both pinned builds
  // (app-mode-routes.ts), kept for local "all" mode.
  "src/routes/dev.emails.tsx",
]);

function isAdminOnly(file: string): boolean {
  if (ADMIN_ONLY_FILES.has(file)) return true;
  return (
    file.startsWith("src/components/admin/") ||
    /^src\/components\/imported-pages\/Admin/.test(file) ||
    file === "src/components/shells/AdminAppShell.tsx" ||
    /^src\/routes\/_authenticated\/admin(\.|$)/.test(file) ||
    /^src\/routes\/api_?\.admin(\.|$)/.test(file) ||
    /^src\/lib\/(admin[-.]|.*-admin[-.])/.test(file) ||
    file === "src/lib/auth/owner-admin.server.ts" ||
    file === "src/lib/db/admin.server.ts" ||
    file === "src/lib/wallet/card-admin.functions.ts" ||
    file === "src/lib/oauth/console-admin.functions.ts" ||
    file === "src/types/admin.ts"
  );
}

function isPublicPage(file: string): boolean {
  return (
    (file.startsWith("src/components/imported-pages/") && !/^src\/components\/imported-pages\/Admin/.test(file)) ||
    (file.startsWith("src/routes/") && !/^src\/routes\/(_authenticated\/admin|api_?\.admin)/.test(file) && !file.includes("api_"))
  );
}

/**
 * Shared server modules a public handler may import. Each is an
 * assertion/client, not an admin surface; they carry no server
 * functions of their own. Growing this list needs the same review as
 * growing the bundle-gate marker exceptions.
 */
const SHARED_SERVER_MODULES = new Set([
  "src/lib/admin-assert.server.ts", // assertAdminRole/assertVipConsoleRole + audit writer
  "src/lib/admin-access.server.ts", // delegated-permission assertions, feature blocks
  "src/lib/auth/owner-admin.server.ts", // owner/bootstrap role resolution
  "src/lib/db/admin.server.ts", // service-role DB client used by member handlers
]);

const ALLOWED_EDGES = new Set([
  // Lazy admin shell; stubbed out of public builds in vite.config.ts and
  // proven absent from dist/ by the bundle leak gate.
  "src/routes/__root.tsx -> src/components/shells/AdminAppShell.tsx",
]);

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourceFiles(path));
    else if (/\.(ts|tsx)$/.test(entry.name)) out.push(path);
  }
  return out;
}

const IMPORT_RE =
  /(?:import|export)\s+(?:[^'"]*?\sfrom\s*)?["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g;

function resolveSpecifier(importer: string, spec: string, files: Set<string>): string | null {
  let candidate: string;
  if (spec.startsWith("@/")) candidate = `src/${spec.slice(2)}`;
  else if (spec.startsWith(".")) candidate = normalize(join(dirname(importer), spec));
  else return null;
  for (const suffix of ["", ".ts", ".tsx", "/index.ts", "/index.tsx"]) {
    if (files.has(candidate + suffix)) return candidate + suffix;
  }
  return null;
}

describe("public/admin import boundary", () => {
  const files = sourceFiles("src").filter(
    (f) => !f.includes("/test/") && !/\.test\.(ts|tsx)$/.test(f) && f !== "src/routeTree.gen.ts",
  );
  const fileSet = new Set(files);
  const edges: { importer: string; target: string; line: number }[] = [];
  for (const importer of files) {
    const lines = readFileSync(importer, "utf8").split("\n");
    lines.forEach((text, index) => {
      if (/^\s*(?:import|export)\s+type\b/.test(text)) return; // type-only: erased, ships nothing
      for (const match of text.matchAll(IMPORT_RE)) {
        const spec = match[1] ?? match[2];
        if (!spec) continue;
        const target = resolveSpecifier(importer, spec, fileSet);
        if (target) edges.push({ importer, target, line: index + 1 });
      }
    });
  }

  it("sanity: the scan sees the real import graph", () => {
    expect(files.length).toBeGreaterThan(2000);
    expect(edges.length).toBeGreaterThan(8000);
    expect(edges.some((e) => e.target === "src/components/shells/AdminAppShell.tsx")).toBe(true);
  });

  it("no public module imports an admin-only module", () => {
    const violations = edges
      .filter((e) => !isAdminOnly(e.importer) && isAdminOnly(e.target))
      .filter((e) => !SHARED_SERVER_MODULES.has(e.target))
      .filter((e) => !ALLOWED_EDGES.has(`${e.importer} -> ${e.target}`))
      .map((e) => `${e.importer}:${e.line} -> ${e.target}`);
    expect(violations).toEqual([]);
  });

  it("no admin module imports a public page or route module", () => {
    const violations = edges
      .filter((e) => isAdminOnly(e.importer) && isPublicPage(e.target))
      .map((e) => `${e.importer}:${e.line} -> ${e.target}`);
    expect(violations).toEqual([]);
  });
});
