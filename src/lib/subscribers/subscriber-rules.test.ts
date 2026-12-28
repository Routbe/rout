// @vitest-environment node
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildSubscribersCsv, isSubscriberToken, normalizeSubscriberEmail } from "./subscriber-rules";
import {
  newSubscriberToken,
  openSubscriberEmail,
  sealSubscriberEmail,
  subscriberEmailHash,
} from "./subscriber-crypto.server";

process.env["SUBSCRIBER_ENCRYPTION_KEY"] = "test-key-test-key-test-key-test-key-0123456789";

describe("signup block privacy", () => {
  it("never stores the address in plain text and binds it to the owner", async () => {
    const sealed = await sealSubscriberEmail("ann@example.org", "owner-a", "root");
    expect(sealed.ciphertext).not.toContain("ann");
    expect(await openSubscriberEmail(sealed.ciphertext, sealed.iv, "owner-a", "root")).toBe("ann@example.org");
    // A row copied to another owner's profile does not decrypt.
    expect(await openSubscriberEmail(sealed.ciphertext, sealed.iv, "owner-b", "root")).toBeNull();
    expect(await openSubscriberEmail(sealed.ciphertext, sealed.iv, "owner-a", "alias")).toBeNull();
  });

  it("dedup hash is broker-only: throws without broker, ignores case via broker pepper", async () => {
    // No broker configured (gate off, env key present): hard
    // throw. There is no runtime env-HMAC rollback path (wave4
    // block3); rollback is deploy-level.
    await expect(subscriberEmailHash("ann@example.org"))
      .rejects.toThrow("kr2_pepper_requires_rust_key_broker");
    // Protocol test double for the broker pepper op (0x16):
    // canned-shape response, request capture. Real broker pepper
    // crypto (byte-identical legacy HMAC) is proven in
    // crates/rout-key-broker/ci/kr2-ts-e2e.ts; this proves the
    // subscriber layer normalizes case and addresses the
    // SUBSCRIBER_ENCRYPTION_KEY_PEPPER slot with the hash label.
    const enc = new TextEncoder();
    const seen: string[][] = [];
    const dir = mkdtempSync(join(tmpdir(), "kr2-subscriber-test-"));
    const socketPath = join(dir, "kr2.sock");
    const sockets = new Set<Socket>();
    const server: Server = createServer((socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      socket.on("error", () => {});
      const chunks: Uint8Array[] = [];
      let handled = false;
      socket.on("data", (chunk: Buffer) => {
        chunks.push(new Uint8Array(chunk));
        const raw = Buffer.concat(chunks);
        if (handled || raw.length < 4 || raw.length < 4 + raw.readUInt32BE(0)) return;
        handled = true;
        expect(raw[9]).toBe(0x16);
        const fields: string[] = [];
        let offset = 18;
        while (offset < raw.length) {
          const len = raw.readUInt32BE(offset);
          fields.push(new TextDecoder().decode(raw.subarray(offset + 4, offset + 4 + len)));
          offset += 4 + len;
        }
        seen.push(fields);
        const outFields = [enc.encode("v1"), new Uint8Array(32).fill(0xab)];
        const payload = Buffer.concat(outFields.map((f) => {
          const head = Buffer.alloc(4);
          head.writeUInt32BE(f.length);
          return Buffer.concat([head, f]);
        }));
        const head = Buffer.alloc(5);
        head.writeUInt32BE(1 + payload.length, 0);
        head[4] = 0;
        socket.end(Buffer.concat([head, payload]));
      });
    });
    await new Promise<void>((resolve) => server.listen(socketPath, resolve));
    process.env["ROUT_KEYRING_KR2_SEALING"] = "1";
    process.env["ROUT_KEY_BROKER_KR2_SOCKET"] = socketPath;
    process.env["ROUT_KEY_BROKER_EPOCH"] = "1";
    try {
      const a = await subscriberEmailHash("Ann@Example.org");
      expect(a).toMatch(/^[0-9a-f]{64}$/);
      expect(await subscriberEmailHash("ann@example.org")).toBe(a);
      // Case folded before the broker sees it; slot + label exact.
      expect(seen).toEqual([
        ["SUBSCRIBER_ENCRYPTION_KEY_PEPPER", "rout-subscriber-hash", "ann@example.org"],
        ["SUBSCRIBER_ENCRYPTION_KEY_PEPPER", "rout-subscriber-hash", "ann@example.org"],
      ]);
    } finally {
      delete process.env["ROUT_KEYRING_KR2_SEALING"];
      delete process.env["ROUT_KEY_BROKER_KR2_SOCKET"];
      delete process.env["ROUT_KEY_BROKER_EPOCH"];
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("issues url-safe one-time tokens", async () => {
    const t = await newSubscriberToken();
    expect(isSubscriberToken(t.token)).toBe(true);
    expect(t.hash).not.toBe(t.token);
  });

  it("CSV leaves out unsubscribed people and neutralises spreadsheet formulas", () => {
    const csv = buildSubscribersCsv([
      { email: "=cmd@x.be", handle: "jona", space: "root", status: "confirmed", createdAt: "2026-01-01T00:00:00.000Z", confirmedAt: null },
      { email: "gone@x.be", handle: "jona", space: "root", status: "unsubscribed", createdAt: "2026-01-01T00:00:00.000Z", confirmedAt: null },
      { email: "wait@x.be", handle: "jona", space: "alias", status: "pending", createdAt: "2026-01-01T00:00:00.000Z", confirmedAt: null },
    ]);
    expect(csv).toContain("'=cmd@x.be");
    expect(csv).not.toContain("gone@x.be");
    expect(csv).toContain("u/jona");
    expect(buildSubscribersCsv([{ email: "wait@x.be", handle: "j", space: "root", status: "pending", createdAt: "x", confirmedAt: null }], { confirmedOnly: true })).not.toContain("wait@x.be");
  });

  it("rejects malformed addresses", () => {
    expect(normalizeSubscriberEmail(" Ann@Example.ORG ")).toBe("ann@example.org");
    expect(normalizeSubscriberEmail("no-at-sign")).toBeNull();
  });
});
