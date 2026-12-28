/**
 * Unit tests for the kr2 broker client framing/dispatch against a
 * protocol-faithful TEST DOUBLE (a local Unix-socket server that
 * speaks frame v2 and returns canned responses). This proves the
 * TS client bytes, schema, caps and status mapping only; it does
 * NOT prove broker crypto. The real TS <-> compiled Rust proof
 * over a live socket is crates/rout-key-broker/ci/kr2-ts-e2e.ts
 * in PR #347 (stacked), run in the key-broker CI job.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  KR2_BROKER_MAX_FRAME,
  Kr2BrokerError,
  kr2BrokerBlindIndex,
  kr2BrokerOpenFreeForm,
  kr2BrokerPepperCandidates,
  kr2BrokerSealContext,
  kr2BrokerSealFreeForm,
  readKr2BrokerConfig,
  type Kr2BrokerConfig,
} from "./keyring-broker.server";

const enc = new TextEncoder();
const lp = (bytes: Uint8Array) => {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
};
const cat = (parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const responseFrame = (status: number, fields: Uint8Array[]) => {
  const payload = cat(fields.map(lp));
  const out = new Uint8Array(4 + 1 + payload.length);
  new DataView(out.buffer).setUint32(0, 1 + payload.length);
  out[4] = status;
  out.set(payload, 5);
  return out;
};

interface Captured {
  raw: Uint8Array;
  opcode: number;
  epoch: bigint;
  fields: Uint8Array[];
}

let server: Server | null = null;
let dir: string | null = null;
const openSockets = new Set<Socket>();

afterEach(async () => {
  // Destroy tracked sockets first: with allowHalfOpen a hung
  // connection otherwise blocks server.close() forever.
  for (const socket of openSockets) socket.destroy();
  openSockets.clear();
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
  server = null;
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = null;
});

/** Start the test double; handler returns raw response bytes or null to hang. */
async function fakeBroker(
  handler: (req: Captured) => Uint8Array | null,
): Promise<{ config: Kr2BrokerConfig; requests: Captured[] }> {
  dir = mkdtempSync(join(tmpdir(), "kr2-broker-test-"));
  const socketPath = join(dir, "kr2.sock");
  const requests: Captured[] = [];
  server = createServer((socket: Socket) => {
    openSockets.add(socket);
    socket.on("close", () => openSockets.delete(socket));
    socket.on("error", () => {});
    const chunks: Uint8Array[] = [];
    let handled = false;
    socket.on("data", (chunk: Buffer) => {
      chunks.push(new Uint8Array(chunk));
      const raw = cat(chunks);
      // Client sends exactly one frame and does not half-close;
      // dispatch when the frame is complete (or oversize-announced
      // responses are handler-driven, request is always one frame).
      if (handled || raw.length < 4) return;
      const announced = new DataView(raw.buffer, raw.byteOffset).getUint32(0);
      if (raw.length < 4 + announced) return;
      handled = true;
      const frameLen = new DataView(raw.buffer, raw.byteOffset).getUint32(0);
      expect(raw.length).toBe(4 + frameLen);
      expect(new TextDecoder().decode(raw.subarray(4, 8))).toBe("RKB2");
      expect(raw[8]).toBe(2);
      const fields: Uint8Array[] = [];
      let offset = 18;
      while (offset < raw.length) {
        const len = new DataView(raw.buffer, raw.byteOffset + offset).getUint32(0);
        fields.push(raw.subarray(offset + 4, offset + 4 + len));
        offset += 4 + len;
      }
      const req: Captured = {
        raw,
        opcode: raw[9]!,
        epoch: new DataView(raw.buffer, raw.byteOffset + 10).getBigUint64(0),
        fields,
      };
      requests.push(req);
      const response = handler(req);
      if (response) socket.end(response);
    });
  });
  await new Promise<void>((resolve) => server!.listen(socketPath, resolve));
  return { config: { socketPath, epoch: 7 }, requests };
}

const sealedFields = [
  enc.encode("v2"),
  enc.encode(`kr2.v2.s1.${btoa("x".repeat(64))}`),
  enc.encode(btoa("n".repeat(12))),
];

describe("kr2 broker client (test double; real proof in #347 e2e)", () => {
  it("sends the exact canonical frame bytes for a free-form seal", async () => {
    const { config, requests } = await fakeBroker(() => responseFrame(0, sealedFields));
    const sealed = await kr2BrokerSealFreeForm(
      config, "FOO_KEY", "rout-subscriber-aes", "subscriber:owner-a:root", "ann@example.org",
    );
    expect(sealed.kid).toBe("v2");
    expect(requests.length).toBe(1);
    // Golden frame: u32be len || RKB2 || v2 || op 0x11 || epoch 7
    // || lp(slot) lp(purpose) lp(aad) lp(plaintext). No material
    // field, no nonce field exists in the schema to send.
    const hex = [...requests[0]!.raw].map((b) => b.toString(16).padStart(2, "0")).join("");
    expect(hex).toBe(
      "0000005e524b42320211000000000000000700000007464f4f5f4b4559" +
      "00000013726f75742d737562736372696265722d616573" +
      "00000017737562736372696265723a6f776e65722d613a726f6f74" +
      "0000000f616e6e406578616d706c652e6f7267",
    );
    expect(requests[0]!.fields.length).toBe(4);
  });

  it("context seal carries padding enum + schema + context fields in fixed order", async () => {
    const { config, requests } = await fakeBroker(() => responseFrame(0, sealedFields));
    await kr2BrokerSealContext(config, "FOO_KEY", "rout-subscriber-aes", {
      schemaVer: 1, table: "subscribers", column: "email_enc",
      rowId: "row-1", subjectId: "owner-a", padding: "fixed",
    }, "ann@example.org");
    const req = requests[0]!;
    expect(req.opcode).toBe(0x13);
    expect(req.epoch).toBe(7n);
    expect(req.fields.length).toBe(9);
    expect([...req.fields[2]!]).toEqual([2]); // fixed
    expect(new DataView(req.fields[3]!.buffer, req.fields[3]!.byteOffset).getUint32(0)).toBe(1);
    expect(new TextDecoder().decode(req.fields[4]!)).toBe("subscribers");
    expect(new TextDecoder().decode(req.fields[8]!)).toBe("ann@example.org");
  });

  it("maps crypto/allowlist open mismatch to null, operational refusals throw", async () => {
    for (const status of [8, 9]) {
      const { config } = await fakeBroker(() => responseFrame(status, []));
      expect(await kr2BrokerOpenFreeForm(
        config, "FOO_KEY", "rout-subscriber-aes", "subscriber:owner-a:root",
        sealedFields[1] ? new TextDecoder().decode(sealedFields[1]) : "", btoa("n".repeat(12)),
      )).toBeNull();
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
    for (const status of [2, 4, 5]) {
      const { config } = await fakeBroker(() => responseFrame(status, []));
      await expect(kr2BrokerOpenFreeForm(
        config, "FOO_KEY", "rout-subscriber-aes", "subscriber:owner-a:root",
        new TextDecoder().decode(sealedFields[1]!), btoa("n".repeat(12)),
      )).rejects.toMatchObject({ name: "Kr2BrokerError", status });
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
  });

  it("refuses oversize, trailing-byte and truncated responses", async () => {
    const oversize = new Uint8Array(4);
    new DataView(oversize.buffer).setUint32(0, KR2_BROKER_MAX_FRAME + 1);
    let fake = await fakeBroker(() => oversize);
    await expect(kr2BrokerSealFreeForm(fake.config, "FOO_KEY", "p", "a", "x"))
      .rejects.toThrow("kr2_broker_response_frame_too_large");
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;

    fake = await fakeBroker(() => cat([responseFrame(0, sealedFields), new Uint8Array([0])]));
    await expect(kr2BrokerSealFreeForm(fake.config, "FOO_KEY", "p", "a", "x"))
      .rejects.toThrow(/trailing|frame_invalid/);
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;

    fake = await fakeBroker(() => new Uint8Array([0, 0]));
    await expect(kr2BrokerSealFreeForm(fake.config, "FOO_KEY", "p", "a", "x"))
      .rejects.toThrow("kr2_broker_response_truncated");
  });

  it("times out fail-closed and refuses unreachable sockets", async () => {
    const { config } = await fakeBroker(() => null);
    await expect(kr2BrokerSealFreeForm(
      { ...config, timeoutMs: 50 }, "FOO_KEY", "p", "a", "x",
    )).rejects.toThrow("kr2_broker_timeout");
    await expect(kr2BrokerSealFreeForm(
      { socketPath: "/nonexistent/kr2.sock", epoch: 1 }, "FOO_KEY", "p", "a", "x",
    )).rejects.toThrow("kr2_broker_unreachable");
  });

  it("config: both env vars or neither, partial throws, relative path throws", () => {
    expect(readKr2BrokerConfig({})).toBeNull();
    expect(readKr2BrokerConfig({
      ROUT_KEY_BROKER_KR2_SOCKET: "/run/rout-key-broker/kr2.sock",
      ROUT_KEY_BROKER_EPOCH: "3",
    })).toEqual({ socketPath: "/run/rout-key-broker/kr2.sock", epoch: 3, timeoutMs: 2000 });
    expect(() => readKr2BrokerConfig({ ROUT_KEY_BROKER_KR2_SOCKET: "/run/x.sock" }))
      .toThrow(Kr2BrokerError);
    expect(() => readKr2BrokerConfig({ ROUT_KEY_BROKER_EPOCH: "3" })).toThrow(Kr2BrokerError);
    expect(() => readKr2BrokerConfig({
      ROUT_KEY_BROKER_KR2_SOCKET: "relative.sock", ROUT_KEY_BROKER_EPOCH: "3",
    })).toThrow(Kr2BrokerError);
    expect(() => readKr2BrokerConfig({
      ROUT_KEY_BROKER_KR2_SOCKET: "/run/x.sock", ROUT_KEY_BROKER_EPOCH: "0",
    })).toThrow(Kr2BrokerError);
  });

  it("blind index + pepper candidates: exact frames, strict response shape", async () => {
    const hashV2 = new Uint8Array(32).fill(0xab);
    const hashV1 = new Uint8Array(32).fill(0xcd);
    const { config, requests } = await fakeBroker((req) =>
      req.opcode === 0x15
        ? responseFrame(0, [enc.encode("v2"), hashV2])
        : responseFrame(0, [enc.encode("v2"), hashV2, enc.encode("v1"), hashV1]),
    );
    const blind = await kr2BrokerBlindIndex(
      config, "FOO_KEY_BLIND", "rout-subscriber-blind", "ann@example.org",
    );
    expect(blind).toEqual({ kid: "v2", indexHex: "ab".repeat(32) });
    const pepper = await kr2BrokerPepperCandidates(
      config, "FOO_KEY_PEPPER", "rout-subscriber-hash", "ann@example.org",
    );
    expect(pepper).toEqual([
      { kid: "v2", hashHex: "ab".repeat(32) },
      { kid: "v1", hashHex: "cd".repeat(32) },
    ]);
    // Schema is [slot, purpose, value] for both ops: no material,
    // label, table/column or normalization field exists to send.
    expect(requests.map((r) => r.opcode)).toEqual([0x15, 0x16]);
    for (const req of requests) {
      expect(req.fields.length).toBe(3);
      expect(new TextDecoder().decode(req.fields[2]!)).toBe("ann@example.org");
    }
  });

  it("index ops throw on every refusal and malformed candidate shape", async () => {
    const hash = new Uint8Array(32).fill(1);
    const cases: { fields: Uint8Array[]; status?: number; needle: string }[] = [
      { fields: [], status: 9, needle: "kr2_broker_index_refused_status_9" },
      { fields: [], status: 6, needle: "kr2_broker_index_refused_status_6" },
      { fields: [], status: 4, needle: "kr2_broker_index_refused_status_4" },
      // Reversed kid order, duplicate hashes, short hash, lone v2:
      // version skew must throw, never return a storeable list.
      { fields: [enc.encode("v1"), hash, enc.encode("v2"), new Uint8Array(32).fill(2)], needle: "kid_shape" },
      { fields: [enc.encode("v2"), hash, enc.encode("v1"), hash], needle: "duplicate" },
      { fields: [enc.encode("v1"), new Uint8Array(31)], needle: "pepper_hash_invalid" },
      { fields: [enc.encode("v2"), hash], needle: "kid_shape" },
      { fields: [enc.encode("v1"), hash, enc.encode("v1")], needle: "pepper_shape" },
    ];
    for (const c of cases) {
      const { config } = await fakeBroker(() => responseFrame(c.status ?? 0, c.fields));
      await expect(kr2BrokerPepperCandidates(config, "S_PEPPER", "p", "x"))
        .rejects.toThrow(c.needle);
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
    const { config } = await fakeBroker(() =>
      responseFrame(0, [enc.encode("v2"), new Uint8Array(31)]));
    await expect(kr2BrokerBlindIndex(config, "S_BLIND", "p", "x"))
      .rejects.toThrow("blind_index_invalid");
    await expect(kr2BrokerBlindIndex(
      { socketPath: "/nonexistent/kr2.sock", epoch: 1 }, "S_BLIND", "p", "x",
    )).rejects.toThrow("kr2_broker_unreachable");
  });
});
