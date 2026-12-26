// @vitest-environment node
/**
 * Synthetic CI proof for docs/security/kek-rotation-spec.md.
 * All key material below is fixed synthetic test data — no env, no DB,
 * no network, no real secret. The model is not wired into runtime code.
 */
import { describe, expect, it } from "vitest";
import {
  findUniquenessCollision,
  hashWithPepper,
  openRow,
  rewrapBatch,
  rollbackBatch,
  RotationError,
  sealRow,
  syntheticKek,
  verifyPepper,
  type Keyring,
  type PepperRing,
  type SealedRow,
} from "./rotation-model";

const PURPOSE = "vault-seed";

async function rings(): Promise<{ v1Only: Keyring; dual: Keyring; v2Only: Keyring }> {
  const v1 = await syntheticKek("synthetic-kek-v1-not-a-secret");
  const v2 = await syntheticKek("synthetic-kek-v2-not-a-secret");
  return {
    v1Only: { v1, current: "v1" },
    dual: { v1, v2, current: "v2" },
    v2Only: { v2, current: "v2" },
  };
}

async function seedRows(keyring: Keyring, count: number): Promise<SealedRow[]> {
  const rows: SealedRow[] = [];
  for (let i = 0; i < count; i++) rows.push(await sealRow(keyring, PURPOSE, `row-${i}`, `synthetic-plaintext-${i}`));
  return rows;
}

describe("kid dual-read (spec 2.1-2.2)", () => {
  it("writes carry the current kid and dual-read opens both versions", async () => {
    const { v1Only, dual } = await rings();
    const old = await sealRow(v1Only, PURPOSE, "row-a", "alpha");
    const fresh = await sealRow(dual, PURPOSE, "row-b", "beta");
    expect(old.kid).toBe("v1");
    expect(fresh.kid).toBe("v2");
    await expect(openRow(dual, PURPOSE, old)).resolves.toBe("alpha");
    await expect(openRow(dual, PURPOSE, fresh)).resolves.toBe("beta");
  });

  it("fails closed on unknown kid and on transplanted rows", async () => {
    const { v1Only, dual, v2Only } = await rings();
    const old = await sealRow(v1Only, PURPOSE, "row-a", "alpha");
    // v1 destroyed / not in ring: no try-all-keys fallback.
    await expect(openRow(v2Only, PURPOSE, old)).rejects.toBeInstanceOf(RotationError);
    // Same blob claimed by another row id: AAD binding refuses.
    await expect(openRow(dual, PURPOSE, { ...old, id: "row-other" })).rejects.toBeInstanceOf(RotationError);
    // Same blob relabelled to the other kid: refuses.
    await expect(openRow(dual, PURPOSE, { ...old, kid: "v2" })).rejects.toBeInstanceOf(RotationError);
  });
});

describe("idempotent batch rewrap with integrity (spec 2.3)", () => {
  it("rewraps v1 -> v2, verifies plaintext, and a second run is a no-op", async () => {
    const { v1Only, dual, v2Only } = await rings();
    const rows = await seedRows(v1Only, 5);

    const first = await rewrapBatch(dual, PURPOSE, rows);
    expect(first.rewrapped).toBe(5);
    expect(first.skippedAlreadyCurrent).toBe(0);
    expect(first.journal).toHaveLength(5);
    for (const [i, row] of first.rows.entries()) {
      expect(row.kid).toBe("v2");
      // Readable with v2 alone: the batch really moved every row.
      await expect(openRow(v2Only, PURPOSE, row)).resolves.toBe(`synthetic-plaintext-${i}`);
    }

    const second = await rewrapBatch(dual, PURPOSE, first.rows);
    expect(second.rewrapped).toBe(0);
    expect(second.skippedAlreadyCurrent).toBe(5);
    expect(second.rows).toEqual(first.rows);
  });

  it("CAS conflict leaves the mutated row readable and reports it", async () => {
    const { v1Only, dual } = await rings();
    const rows = await seedRows(v1Only, 3);
    const inventory = new Map(rows.map((row) => [row.id, row]));
    // Row 1 changed after inventory (concurrent write under v1).
    const mutated = await sealRow(v1Only, PURPOSE, "row-1", "changed-concurrently");
    const live = [rows[0]!, mutated, rows[2]!];

    const result = await rewrapBatch(dual, PURPOSE, live, inventory);
    expect(result.casConflicts).toEqual(["row-1"]);
    expect(result.rewrapped).toBe(2);
    const conflicted = result.rows.find((row) => row.id === "row-1")!;
    expect(conflicted.kid).toBe("v1");
    await expect(openRow(dual, PURPOSE, conflicted)).resolves.toBe("changed-concurrently");
  });

  it("refuses downgrade outside journal rollback", async () => {
    const { dual, v1Only } = await rings();
    const fresh = await sealRow(dual, PURPOSE, "row-a", "alpha");
    await expect(rewrapBatch(v1Only, PURPOSE, [fresh])).rejects.toBeInstanceOf(RotationError);
  });
});

describe("journal rollback (spec 2.4)", () => {
  it("restores exact v1 rows while dual-read is still active", async () => {
    const { v1Only, dual } = await rings();
    const rows = await seedRows(v1Only, 4);
    const batch = await rewrapBatch(dual, PURPOSE, rows);
    const restored = await rollbackBatch(dual, PURPOSE, batch.rows, batch.journal);
    expect(restored).toEqual(rows);
    for (const [i, row] of restored.entries()) {
      await expect(openRow(v1Only, PURPOSE, row)).resolves.toBe(`synthetic-plaintext-${i}`);
    }
  });
});

describe("pepper dual-verify and uniqueness (spec 3)", () => {
  const ringV1: PepperRing = { pv1: "synthetic-pepper-v1-not-a-secret", current: "pv1" };
  const ringDual: PepperRing = {
    pv1: "synthetic-pepper-v1-not-a-secret",
    pv2: "synthetic-pepper-v2-not-a-secret",
    current: "pv2",
  };

  it("verifies pv1 during the window and upgrades on present", async () => {
    const stored = await hashWithPepper(ringV1, "client-secret-presented");
    expect(stored.startsWith("pv1:")).toBe(true);

    const result = await verifyPepper(ringDual, stored, "client-secret-presented");
    expect(result.ok).toBe(true);
    expect(result.upgradedHash?.startsWith("pv2:")).toBe(true);

    const after = await verifyPepper(ringDual, result.upgradedHash!, "client-secret-presented");
    expect(after).toEqual({ ok: true, upgradedHash: null });

    const wrong = await verifyPepper(ringDual, stored, "not-the-secret");
    expect(wrong.ok).toBe(false);
  });

  it("dual-lookup catches the same person across pepper versions", async () => {
    const registeredV1 = await hashWithPepper(ringV1, "canonical-anchor-synthetic");
    const registeredV2 = await hashWithPepper(ringDual, "someone-else-synthetic");

    // Re-presenting under pv2 still collides with the pv1 registration:
    // one person cannot become two identities during the window.
    await expect(
      findUniquenessCollision(ringDual, [registeredV1, registeredV2], "canonical-anchor-synthetic"),
    ).resolves.toBe(registeredV1);
    await expect(
      findUniquenessCollision(ringDual, [registeredV1, registeredV2], "new-person-synthetic"),
    ).resolves.toBeNull();
  });

  it("fails closed on unknown pepper version tags", async () => {
    await expect(verifyPepper(ringDual, `pv9:${"0".repeat(64)}`, "x")).rejects.toBeInstanceOf(RotationError);
    await expect(verifyPepper(ringDual, "not-a-hash", "x")).rejects.toBeInstanceOf(RotationError);
  });
});
