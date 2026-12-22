// @vitest-environment node
/**
 * Hard gate: the SECURITY DEFINER inventory must classify every definer in
 * the committed schema snapshot, exactly. A PR that adds, removes, renames
 * or re-signatures a SECURITY DEFINER function without updating
 * docs/security/definer-inventory.md fails here, so no unclassified definer
 * can merge. The 45 definers added after the original 560 (classes L/M/N,
 * migrations 0314/0319/0320/0322/0327/0331/0332/0333/0335/0336/0337) additionally prove
 * their guard shape:
 * pinned search_path, a caller guard (L/M) or a token/hash argument the
 * body verifies (N), and an explicit PUBLIC revoke + rout_app grant in the
 * migration that created them. Live PUBLIC-execute state on a full replay
 * is asserted by definer-public-revoke-0312.test.ts.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  definerKey,
  isSecurityDefinerDef,
  searchPathFromDef,
} from "../../scripts/security-definer-policy";

const ROOT = join(__dirname, "..", "..");
type SnapshotFn = { schema: string; name: string; args: string; def: string };
const snapshot = JSON.parse(readFileSync(join(ROOT, "db", "schema.snapshot.json"), "utf8")) as {
  functions: SnapshotFn[];
};
const definers = snapshot.functions.filter((f) => isSecurityDefinerDef(f.def));
const byKey = new Map(definers.map((f) => [definerKey(f.schema, f.name, f.args), f]));

const inventory = readFileSync(join(ROOT, "docs", "security", "definer-inventory.md"), "utf8");
const entries = [...inventory.matchAll(/^- `([^`]+)`/gm)].map((m) => m[1]!);

/** Entries under a `### <letter> ...` heading, until the next heading. */
function classEntries(letter: string): string[] {
  const section = inventory.split(new RegExp(`^### ${letter} `, "m"))[1];
  if (!section) return [];
  const body = section.split(/^### /m)[0]!;
  return [...body.matchAll(/^- `([^`]+)`/gm)].map((m) => m[1]!);
}

const migrations = readdirSync(join(ROOT, "db"))
  .filter((f) => f.endsWith(".sql"))
  .map((f) => readFileSync(join(ROOT, "db", f), "utf8"))
  .join("\n");

describe("SECURITY DEFINER inventory is complete and exact", () => {
  it("classifies every definer in the snapshot, with no stale or duplicate entries", () => {
    expect(new Set(entries).size, "duplicate inventory entries").toBe(entries.length);
    const classified = new Set(entries);
    const unclassified = [...byKey.keys()].filter((k) => !classified.has(k)).sort();
    const stale = entries.filter((k) => !byKey.has(k)).sort();
    expect(
      unclassified,
      "unclassified SECURITY DEFINER(s): add each to a class in docs/security/definer-inventory.md",
    ).toEqual([]);
    expect(stale, "inventory entries that no longer exist in the snapshot").toEqual([]);
    expect(entries.length).toBe(definers.length);
  });

  it("every definer pins search_path to pg_catalog, pg_temp", () => {
    const unpinned = definers
      .filter((f) => (searchPathFromDef(f.def) ?? []).join(", ") !== "pg_catalog, pg_temp")
      .map((f) => definerKey(f.schema, f.name, f.args));
    expect(unpinned).toEqual([]);
  });
});

describe("the 45 post-inventory definers (classes L/M/N) are guarded", () => {
  const L = classEntries("L");
  const M = classEntries("M");
  const N = classEntries("N");

  it("counts 18 system/admin-guarded, 15 caller-bound and 12 token/hash-bound", () => {
    expect([L.length, M.length, N.length]).toEqual([18, 15, 12]);
  });

  it("L/M bodies guard on rout_current_user_id with errcode 42501", () => {
    for (const key of [...L, ...M]) {
      const fn = byKey.get(key);
      expect(fn, key).toBeDefined();
      expect(fn!.def, key).toContain("rout_current_user_id");
      expect(fn!.def, key).toContain("42501");
    }
  });

  it("N bodies verify a token/hash argument instead of trusting the caller", () => {
    for (const key of N) {
      const fn = byKey.get(key);
      expect(fn, key).toBeDefined();
      // A hash/token parameter exists and the body compares against stored state.
      expect(fn!.args, key).toMatch(/hash/);
      expect(fn!.def.toLowerCase(), key).toMatch(/hash\s*=|=\s*\w*hash|<>|expires_at|revoked_at/);
    }
  });

  it("each L/M/N definer was created with PUBLIC revoked and rout_app granted", () => {
    for (const key of [...L, ...M, ...N]) {
      const fn = byKey.get(key)!;
      // Migration grant statements use type-only signatures; the 0322 loop
      // lists them as string literals. Either form names the function.
      const named = migrations.includes(`public.${fn.name}(`);
      expect(named, `${key} named in a migration`).toBe(true);
      const revoke = new RegExp(
        `(revoke[^;]*function\\s+public\\.${fn.name}\\([^)]*\\)[^;]*from public|'public\\.${fn.name}\\([^']*\\)')`,
        "i",
      );
      expect(revoke.test(migrations), `${key} PUBLIC revoke in its migration`).toBe(true);
    }
    // The creating migrations state the grant pattern explicitly.
    for (const file of ["0314", "0319", "0320", "0322", "0327", "0331", "0332", "0333", "0335", "0336", "0337"]) {
      const sql = readdirSync(join(ROOT, "db"))
        .filter((f) => f.startsWith(file))
        .map((f) => readFileSync(join(ROOT, "db", f), "utf8"))
        .join("\n");
      expect(sql, file).toMatch(/from public/i);
      expect(sql, file).toMatch(/grant execute[^;]*to rout_app/i);
    }
  });
});
