// @vitest-environment node
/**
 * CEILING-4 ZK-database proofs. The central one: after shredding, a
 * restored backup (wrapped DEK + sealed fields + blind indexes, exactly
 * what WAL/backup holds) cannot open anything, because the per-user
 * Transit key that lived outside Postgres is destroyed.
 */
import { describe, expect, it } from "vitest";
import {
  auditAnchorEntryHash,
  disclosureHeadsRoot,
  encodeAuditAnchorEntry,
  runAuditAnchor,
} from "./anchor";
import { blindIndex, normalizeBlindValue } from "./blind-index";
import { FakeUserKeyTransit } from "./fake-user-key-transit";
import {
  ZkUnavailableError,
  userTransitKeyName,
  type ZkAnchorRow,
  type ZkDbPort,
  type ZkKeyRow,
} from "./port";
import { isSealedField, openField, sealField } from "./seal";
import { ZkDbService } from "./service.server";
import { OpenBaoUserKeyTransit } from "./transit.server";

const ALICE = "11111111-1111-4111-8111-111111111111";
const BOB = "22222222-2222-4222-8222-222222222222";

/** In-memory ZkDbPort mirroring db/0333 semantics, incl. tombstones. */
class MemoryDb implements ZkDbPort {
  keys = new Map<string, ZkKeyRow>();
  sealed = new Map<string, string>();
  blind = new Map<string, { userId: string; index: Uint8Array; version: number }>();
  anchors: ZkAnchorRow[] = [];
  heads: string[] = [];
  head = { lastId: 7, lastHash: "a".repeat(64), rowCount: 7 };

  async registerKey(userId: string, keyName: string, wrappedDek: string, keyVersion: number) {
    const existing = this.keys.get(userId);
    if (existing) {
      if (existing.status !== "active") throw new ZkUnavailableError();
      return "exists" as const;
    }
    this.keys.set(userId, {
      status: "active",
      wrappedDek,
      transitKeyName: keyName,
      transitKeyVersion: keyVersion,
    });
    return "registered" as const;
  }
  async getKey(userId: string) {
    return this.keys.get(userId) ?? null;
  }
  async putSealed(userId: string, field: string, ciphertext: string) {
    if (this.keys.get(userId)?.status !== "active") return false;
    this.sealed.set(`${userId}|${field}`, ciphertext);
    return true;
  }
  async getSealed(userId: string, field: string) {
    return this.sealed.get(`${userId}|${field}`) ?? null;
  }
  async putBlindIndex(userId: string, field: string, index: Uint8Array, version: number) {
    if (this.keys.get(userId)?.status !== "active") return false;
    this.blind.set(`${userId}|${field}`, { userId, index: new Uint8Array(index), version });
    return true;
  }
  async lookupBlindIndex(field: string, index: Uint8Array, version: number) {
    for (const [key, row] of this.blind) {
      if (!key.endsWith(`|${field}`) || row.version !== version) continue;
      if (row.index.length === index.length && row.index.every((b, i) => b === index[i])) {
        return row.userId;
      }
    }
    return null;
  }
  async shredBegin(userId: string) {
    const row = this.keys.get(userId);
    if (!row) return null;
    if (row.status === "active") row.status = "shredding";
    return { status: row.status, transitKeyName: row.transitKeyName };
  }
  async shredComplete(userId: string) {
    const row = this.keys.get(userId);
    if (!row || row.status !== "shredding") return false;
    row.status = "shredded";
    row.wrappedDek = null;
    for (const key of [...this.sealed.keys()]) if (key.startsWith(`${userId}|`)) this.sealed.delete(key);
    for (const key of [...this.blind.keys()]) if (key.startsWith(`${userId}|`)) this.blind.delete(key);
    return true;
  }
  async disclosureHeads() {
    return this.heads;
  }
  async auditHead() {
    return this.head;
  }
  async recordAnchor(row: ZkAnchorRow) {
    const existing = this.anchors.find((a) => a.entryHash === row.entryHash);
    if (existing) return this.anchors.indexOf(existing) + 1;
    this.anchors.push(row);
    return this.anchors.length;
  }
  async latestAnchor() {
    return this.anchors[this.anchors.length - 1] ?? null;
  }
  /** Deep copy = what a backup/WAL restore would bring back. */
  backup(): MemoryDb {
    const copy = new MemoryDb();
    copy.keys = new Map([...this.keys].map(([k, v]) => [k, { ...v }]));
    copy.sealed = new Map(this.sealed);
    copy.blind = new Map(
      [...this.blind].map(([k, v]) => [k, { ...v, index: new Uint8Array(v.index) }]),
    );
    copy.anchors = [...this.anchors];
    copy.heads = [...this.heads];
    copy.head = { ...this.head };
    return copy;
  }
}

function setup() {
  const db = new MemoryDb();
  const transit = new FakeUserKeyTransit();
  return { db, transit, svc: new ZkDbService(db, transit) };
}

describe("per-user DEK envelope", () => {
  it("provisions, seals and opens; stored form carries no plaintext", async () => {
    const { db, svc } = setup();
    expect(await svc.provision(ALICE)).toBe("registered");
    expect(await svc.provision(ALICE)).toBe("exists");
    await svc.seal(ALICE, "email", "alice@example.org");
    const stored = await db.getSealed(ALICE, "email");
    expect(stored).not.toBeNull();
    expect(isSealedField(stored!)).toBe(true);
    expect(stored).not.toContain("alice");
    expect(await svc.open(ALICE, "email")).toBe("alice@example.org");
    expect(await svc.open(ALICE, "phone")).toBeNull();
  });

  it("ciphertext does not open for another user or field (AAD binding)", async () => {
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const sealed = await sealField(dek, ALICE, "email", "alice@example.org");
    await expect(openField(dek, BOB, "email", sealed)).rejects.toBeInstanceOf(ZkUnavailableError);
    await expect(openField(dek, ALICE, "phone", sealed)).rejects.toBeInstanceOf(ZkUnavailableError);
    const tampered = sealed.slice(0, -2) + (sealed.endsWith("A") ? "B" : "A") + sealed.slice(-1);
    await expect(openField(dek, ALICE, "email", tampered)).rejects.toBeInstanceOf(ZkUnavailableError);
  });

  it("users are isolated: Bob's DEK cannot open Alice's field", async () => {
    const { db, svc } = setup();
    await svc.provision(ALICE);
    await svc.provision(BOB);
    await svc.seal(ALICE, "email", "alice@example.org");
    const aliceSealed = (await db.getSealed(ALICE, "email"))!;
    await db.putSealed(BOB, "email", aliceSealed);
    await expect(svc.open(BOB, "email")).rejects.toBeInstanceOf(ZkUnavailableError);
  });
});

describe("crypto-shredding", () => {
  it("destroying the Transit key shreds live data AND a restored backup", async () => {
    const { db, transit, svc } = setup();
    await svc.provision(ALICE);
    await svc.seal(ALICE, "email", "alice@example.org");
    await svc.indexField(ALICE, "email", "alice@example.org");
    // Backup taken BEFORE deletion, as WAL/backup would hold it.
    const backup = db.backup();
    expect(backup.keys.get(ALICE)?.wrappedDek).toMatch(/^vault:v1:/);

    expect(await svc.shred(ALICE)).toBe("shredded");
    expect(transit.hasUserKey(ALICE)).toBe(false);
    expect(db.keys.get(ALICE)?.status).toBe("shredded");
    expect(db.keys.get(ALICE)?.wrappedDek).toBeNull();

    // Restore the pre-deletion backup into a fresh service sharing the
    // same OpenBao: the wrapped DEK is back, the Transit key is not.
    const restored = new ZkDbService(backup, transit);
    await expect(restored.open(ALICE, "email")).rejects.toBeInstanceOf(ZkUnavailableError);
    // And the tombstone path refuses re-registration under the same id
    // once the restored row is marked shredded by a re-run of shred.
    expect(await restored.shred(ALICE)).toBe("shredded");
    await expect(restored.provision(ALICE)).rejects.toBeInstanceOf(ZkUnavailableError);
  });

  it("shred is retryable and idempotent; no-key still destroys orphans", async () => {
    const { transit, svc } = setup();
    await svc.provision(ALICE);
    expect(await svc.shred(ALICE)).toBe("shredded");
    expect(await svc.shred(ALICE)).toBe("already-shredded");
    await transit.provisionUserKey(BOB); // orphan from crashed provision
    expect(await svc.shred(BOB)).toBe("no-key");
    expect(transit.hasUserKey(BOB)).toBe(false);
  });

  it("OpenBao down during shred: refuses, stays shredding, seals blocked", async () => {
    const { db, transit, svc } = setup();
    await svc.provision(ALICE);
    await svc.seal(ALICE, "email", "alice@example.org");
    transit.unavailable = true;
    await expect(svc.shred(ALICE)).rejects.toBeInstanceOf(ZkUnavailableError);
    expect(db.keys.get(ALICE)?.status).toBe("shredding");
    transit.unavailable = false;
    await expect(svc.seal(ALICE, "email", "new@example.org")).rejects.toBeInstanceOf(
      ZkUnavailableError,
    );
    expect(await svc.shred(ALICE)).toBe("shredded");
  });

  it("fail-closed when OpenBao is unavailable: no seal/open/index/lookup", async () => {
    const { transit, svc } = setup();
    await svc.provision(ALICE);
    await svc.seal(ALICE, "email", "alice@example.org");
    transit.unavailable = true;
    await expect(svc.open(ALICE, "email")).rejects.toBeInstanceOf(ZkUnavailableError);
    await expect(svc.indexField(ALICE, "email", "alice@example.org")).rejects.toBeInstanceOf(
      ZkUnavailableError,
    );
    await expect(svc.lookup("email", "alice@example.org")).rejects.toBeInstanceOf(
      ZkUnavailableError,
    );
  });
});

describe("blind indexes", () => {
  it("lookup by value without plaintext at rest; normalization folds case", async () => {
    const { db, svc } = setup();
    await svc.provision(ALICE);
    await svc.indexField(ALICE, "email", "Alice@Example.org");
    const stored = db.blind.get(`${ALICE}|email`)!;
    expect(stored.index.length).toBe(32);
    expect(Buffer.from(stored.index).toString("utf8")).not.toContain("alice");
    expect(await svc.lookup("email", "  alice@example.org ")).toBe(ALICE);
    expect(await svc.lookup("email", "bob@example.org")).toBeNull();
  });

  it("index is deterministic per field and differs across fields", async () => {
    const transit = new FakeUserKeyTransit();
    const a = await blindIndex(transit, "email", "alice@example.org");
    const b = await blindIndex(transit, "email", "ALICE@example.org");
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(true);
    // Same string under another field: different domain, different index.
    const c = await blindIndex(transit, "handle", "alice@example.org");
    expect(Buffer.from(a).equals(Buffer.from(c))).toBe(false);
  });

  it("unknown fields and empty values refuse (no silent weak normalization)", () => {
    expect(() => normalizeBlindValue("legal_name", "Alice")).toThrow(ZkUnavailableError);
    expect(() => normalizeBlindValue("email", "   ")).toThrow(ZkUnavailableError);
    expect(normalizeBlindValue("handle", "@Alice")).toBe("alice");
    expect(normalizeBlindValue("phone", "+32 (470) 12-34-56")).toBe("+32470123456");
  });
});

describe("audit anchoring", () => {
  it("disclosure root is order-independent and changes with the set", () => {
    const h1 = "1".repeat(64);
    const h2 = "2".repeat(64);
    expect(disclosureHeadsRoot([h1, h2])).toBe(disclosureHeadsRoot([h2, h1]));
    expect(disclosureHeadsRoot([h1])).not.toBe(disclosureHeadsRoot([h1, h2]));
    expect(disclosureHeadsRoot([])).toMatch(/^[0-9a-f]{64}$/);
    expect(() => disclosureHeadsRoot(["not-a-hash"])).toThrow(ZkUnavailableError);
  });

  it("entry encoding is canonical and hash-stable", () => {
    const entry = {
      day: "2026-12-13",
      lastId: 7,
      lastHash: "a".repeat(64),
      rowCount: 7,
      disclosureRoot: "b".repeat(64),
    };
    const text = new TextDecoder().decode(encodeAuditAnchorEntry(entry));
    expect(text).toBe(
      "rout-anchor/v1\naudit-chain-head\nday=2026-12-13\nlastId=7\n" +
        `lastHash=sha256:${"a".repeat(64)}\nrowCount=7\ndisclosureRoot=sha256:${"b".repeat(64)}\n`,
    );
    expect(auditAnchorEntryHash(entry)).toBe(auditAnchorEntryHash({ ...entry }));
    expect(() => encodeAuditAnchorEntry({ ...entry, day: "13-12-2026" })).toThrow(
      ZkUnavailableError,
    );
  });

  it("worker anchors once, then no-ops; backwards head refuses", async () => {
    const db = new MemoryDb();
    db.heads = ["1".repeat(64), "2".repeat(64)];
    const appended: Uint8Array[] = [];
    const tlog = {
      async append(entry: Uint8Array) {
        appended.push(entry);
        return { index: appended.length - 1 };
      },
    };
    const first = await runAuditAnchor(db, tlog, "2026-12-13");
    expect(first.outcome).toBe("anchored");
    expect(first.row.tlogIndex).toBe(0);
    const second = await runAuditAnchor(db, tlog, "2026-12-13");
    expect(second.outcome).toBe("already-anchored");
    expect(appended.length).toBe(1);

    db.head = { lastId: 3, lastHash: "c".repeat(64), rowCount: 3 };
    await expect(runAuditAnchor(db, tlog, "2026-12-14")).rejects.toBeInstanceOf(
      ZkUnavailableError,
    );
    expect(appended.length).toBe(1);
  });

  it("append failure records nothing as anchored", async () => {
    const db = new MemoryDb();
    const tlog = {
      async append(): Promise<{ index: number }> {
        throw new ZkUnavailableError();
      },
    };
    await expect(runAuditAnchor(db, tlog, "2026-12-13")).rejects.toBeInstanceOf(
      ZkUnavailableError,
    );
    expect(db.anchors).toEqual([]);
  });
});

describe("OpenBao adapter configuration (legacy/admin fail-closed)", () => {
  const base = {
    ROUT_KEK_PROVIDER: "openbao-transit",
    OPENBAO_ADDR: "https://10.10.2.21:8200",
    OPENBAO_ROLE_ID_FILE: "/run/rout/openbao-role-id",
    OPENBAO_SECRET_ID_FILE: "/run/rout/openbao-secret-id",
  };
  it("legacy mode (unset/unknown provider) refuses construction", () => {
    expect(() => new OpenBaoUserKeyTransit({ ...base, ROUT_KEK_PROVIDER: undefined })).toThrow(
      ZkUnavailableError,
    );
    expect(() => new OpenBaoUserKeyTransit({ ...base, ROUT_KEK_PROVIDER: "env" })).toThrow(
      ZkUnavailableError,
    );
  });
  it("admin mode refuses even when configured", () => {
    expect(() => new OpenBaoUserKeyTransit(base, { mode: "admin" })).toThrow(ZkUnavailableError);
  });
  it("non-https or credentialed address refuses", () => {
    expect(
      () => new OpenBaoUserKeyTransit({ ...base, OPENBAO_ADDR: "http://10.10.2.21:8200" }),
    ).toThrow(ZkUnavailableError);
    expect(
      () => new OpenBaoUserKeyTransit({ ...base, OPENBAO_ADDR: "https://user:pass@host:8200" }),
    ).toThrow(ZkUnavailableError);
  });
  it("key name derives deterministically from the user id", () => {
    expect(userTransitKeyName(ALICE)).toBe(`rout-user-${ALICE}`);
    expect(() => userTransitKeyName("not-a-uuid")).toThrow(ZkUnavailableError);
  });
});
