// @vitest-environment node
import { describe, expect, it } from "vitest";
import { runMigration, type MigrationDest, type MigrationSource } from "./migration";
import { sha256Hex } from "./envelope";

function fakeStores(sourceData: Record<string, string>, destData: Record<string, { sha: string }>) {
  const writes: string[] = [];
  const source: MigrationSource = {
    async list() { return Object.keys(sourceData).map((key) => ({ key, size: sourceData[key]!.length })); },
    async get(key) { return new TextEncoder().encode(sourceData[key]); },
  };
  const dest: MigrationDest = {
    async head(key) { return destData[key] ? { sha256: destData[key]!.sha, size: 1 } : null; },
    async put(key, _bytes, sha) { writes.push(key); destData[key] = { sha }; },
  };
  return { source, dest, writes, destData };
}

describe("storage migration core", () => {
  it("dry-run is the default and writes nothing", async () => {
    const { source, dest, writes } = fakeStores({ a: "1", b: "2" }, {});
    const report = await runMigration(source, dest, { sha256: sha256Hex });
    expect(report.dryRun).toBe(true);
    expect(report.plannedCopies).toEqual(["a", "b"]);
    expect(writes).toEqual([]);
  });
  it("execute copies, verifies, and a re-run skips everything (idempotent)", async () => {
    const { source, dest, destData } = fakeStores({ a: "1", b: "2" }, {});
    const first = await runMigration(source, dest, { dryRun: false, sha256: sha256Hex });
    expect(first.copied).toEqual(["a", "b"]);
    const second = await runMigration(source, dest, { dryRun: false, sha256: sha256Hex });
    expect(second.copied).toEqual([]);
    expect(second.skipped).toEqual(["a", "b"]);
    expect(Object.keys(destData).sort()).toEqual(["a", "b"]);
  });
  it("resume state skips verified keys without touching the destination", async () => {
    const { source, dest, writes } = fakeStores({ a: "1", b: "2" }, {});
    const report = await runMigration(source, dest, {
      dryRun: false, sha256: sha256Hex, resumeVerified: new Set(["a"]),
    });
    expect(report.skipped).toEqual(["a"]);
    expect(report.copied).toEqual(["b"]);
    expect(writes).toEqual(["b"]);
  });
  it("different destination checksum is a conflict, never an overwrite", async () => {
    const { source, dest, writes } = fakeStores({ a: "new" }, { a: { sha: "f".repeat(64) } });
    const report = await runMigration(source, dest, { dryRun: false, sha256: sha256Hex });
    expect(report.conflicts).toHaveLength(1);
    expect(writes).toEqual([]);
    const forced = await runMigration(source, dest, { dryRun: false, sha256: sha256Hex, allowOverwrite: true });
    expect(forced.copied).toEqual(["a"]);
  });
  it("transform runs before write (envelope hook) and failures are reported per key", async () => {
    const { source, dest } = fakeStores({ a: "1", boom: "2" }, {});
    const report = await runMigration(source, dest, {
      dryRun: false, sha256: sha256Hex,
      transform: async (key, bytes) => {
        if (key === "boom") throw new Error("transit down");
        return bytes;
      },
    });
    expect(report.copied).toEqual(["a"]);
    expect(report.failed).toEqual([{ key: "boom", reason: "transit down" }]);
  });
});
