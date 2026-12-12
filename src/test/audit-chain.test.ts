import { describe, expect, it } from "vitest";
import {
  GENESIS_HASH, chainInput, chainInputV2, checkpointMessage, sha256Hex,
  signCheckpointEd25519, verifyChain, verifyCheckpointEd25519, type AuditRow,
} from "@/lib/audit-chain";

async function row(id: number, prev: string, eventType: string): Promise<AuditRow> {
  const base = { eventType, userId: "u1", actorId: "u1", payloadText: "{}", createdAt: "2026-10-30T16:48:00.000Z" };
  return { id, ...base, prevHash: prev, currentHash: await sha256Hex(chainInput(prev, base)) };
}

describe("audit chain", () => {
  it("accepts an intact chain", async () => {
    const a = await row(1, GENESIS_HASH, "login");
    const b = await row(2, a.currentHash, "vault_export");
    expect(await verifyChain([a, b])).toBeNull();
  });

  it("detects a tampered row", async () => {
    const a = await row(1, GENESIS_HASH, "login");
    const b = await row(2, a.currentHash, "vault_export");
    expect(await verifyChain([{ ...a, eventType: "nothing" }, b])).toBe(1);
  });
});

async function rowV2(id: number, prev: string, eventType: string): Promise<AuditRow> {
  const base = {
    id, eventType, userId: "u1", actorId: null, ipHash: "aabbcc", userAgentHash: null,
    hashVersion: 2, payloadText: "{}", createdAt: "2026-10-30T16:48:00.000Z",
  };
  return { ...base, prevHash: prev, currentHash: await sha256Hex(chainInputV2(prev, base)) };
}

describe("audit chain v2 (M2, db/0305)", () => {
  it("accepts a mixed v1 -> v2 chain", async () => {
    const a = await row(1, GENESIS_HASH, "login");
    const b = await rowV2(2, a.currentHash, "vault_export");
    expect(await verifyChain([a, b])).toBeNull();
  });

  it("detects tampering with ip_hash, id and null-vs-empty", async () => {
    const a = await rowV2(1, GENESIS_HASH, "login");
    expect(await verifyChain([{ ...a, ipHash: "ddeeff" }])).toBe(1);
    expect(await verifyChain([{ ...a, id: 99 }])).toBe(99);
    expect(await verifyChain([{ ...a, actorId: "" }])).toBe(1);
    expect(await verifyChain([{ ...a, userAgentHash: "aabbcc" }])).toBe(1);
  });
});

describe("asymmetric checkpoint signing (M2)", () => {
  it("signs with Ed25519 and verifies against the public key only", async () => {
    const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64");
    const cp = { day: "2026-12-11", lastId: 42, lastHash: "f".repeat(64), rowCount: 42 };
    const { signature, publicKey } = await signCheckpointEd25519(pkcs8, checkpointMessage(cp));
    expect(await verifyCheckpointEd25519(publicKey, checkpointMessage(cp), signature)).toBe(true);
    // A rewritten chain head does not verify against the anchored signature.
    expect(await verifyCheckpointEd25519(publicKey, checkpointMessage({ ...cp, lastHash: "e".repeat(64) }), signature)).toBe(false);
    expect(await verifyCheckpointEd25519(publicKey, checkpointMessage(cp), "AAAA")).toBe(false);
  });
});
