// @vitest-environment node
/**
 * Negative proof for the bundle leak gate: a planted admin marker in a
 * synthetic dist/ MUST be reported, a clean dist/ must pass, and an
 * empty/missing dist/ must fail closed instead of passing vacuously.
 * The CI "App-mode builds" job additionally plants a marker into the
 * real public build output and asserts the gate rejects it.
 */
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { scanBundle } from "../../scripts/bundle-leak-gate";

const dirs: string[] = [];
function fakeDist(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "rout-bundle-leak-"));
  dirs.push(dir);
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(join(dir, name, ".."), { recursive: true });
    writeFileSync(join(dir, name), content);
  }
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("bundle leak gate", () => {
  it("fails on a planted admin marker in the public bundle", () => {
    const dir = fakeDist({
      "public/assets/index-abc.js": "console.log('rout');",
      "server/chunks/admin.mjs": "const x = 'bulkGrantVipToUsers'; // planted",
    });
    const scan = scanBundle(dir, "public");
    expect(scan.findings).toContainEqual({
      file: "server/chunks/admin.mjs",
      marker: "bulkGrantVipToUsers",
      category: "admin-server-fn",
    });
  });

  it("fails on a planted admin route and portal string", () => {
    const dir = fakeDist({
      "public/assets/app.js": "fetch('/admin/console'); const t='Dit beheerportaal is alleen voor beheerders';",
    });
    const markers = scanBundle(dir, "public").findings.map((f) => f.marker);
    expect(markers).toContain("/admin/console");
    expect(markers).toContain("Dit beheerportaal is alleen voor beheerders");
  });

  it("passes a clean public bundle (amIAdmin and /admin link are legitimate)", () => {
    const dir = fakeDist({
      "public/assets/index-abc.js": "amIAdmin(); location='/admin'; fetch('/admin/verifications');",
      "server/index.mjs": "export default {};",
    });
    expect(scanBundle(dir, "public").findings).toEqual([]);
  });

  it("fails on a planted cron marker in the admin bundle", () => {
    const dir = fakeDist({ "server/index.mjs": "route('api_.public.cron.cleanup-assets');" });
    expect(scanBundle(dir, "admin").findings.length).toBeGreaterThan(0);
  });

  it("fails closed on an empty or missing bundle", () => {
    const empty = fakeDist({});
    expect(() => scanBundle(empty, "public")).toThrow(/empty bundle/);
    expect(() => scanBundle(join(empty, "does-not-exist"), "public")).toThrow();
    const noJs = fakeDist({ "public/robots.txt": "User-agent: *" });
    expect(() => scanBundle(noJs, "public")).toThrow(/empty bundle/);
  });
});
