// @vitest-environment node
/**
 * CIMD fetch boundary: the connection is pinned to the DNS addresses
 * that were validated (no second resolution, so no rebinding TOCTOU),
 * TLS SNI / Host still name the original host, redirects are
 * revalidated and re-pinned, and the 64 KiB cap aborts while streaming
 * instead of buffering the whole body first.
 */
import { EventEmitter } from "node:events";
import { beforeEach, describe, expect, it, vi } from "vitest";

type FakeResponseSpec = {
  status: number;
  headers?: Record<string, string>;
  chunks?: Uint8Array[];
  onChunk?: (index: number) => void;
};

const mocks = vi.hoisted(() => ({
  validate: vi.fn(),
  request: vi.fn(),
  responses: [] as FakeResponseSpec[],
  calls: [] as { url: URL; options: Record<string, unknown> }[],
}));

vi.mock("@/lib/security/ssrf-guard.server", () => ({
  validateOutboundUrlWithAddresses: mocks.validate,
}));
vi.mock("node:https", () => ({ default: { request: mocks.request } }));

import { fetchCimdDocument, pinnedLookupFor, readCappedBody } from "./cimd.server";

const DOC = { client_id: "https://agent.example/meta.json", client_name: "Agent" };
const jsonChunk = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));

function fakeResponse(spec: FakeResponseSpec) {
  const chunks = spec.chunks ?? [];
  return {
    statusCode: spec.status,
    headers: spec.headers ?? { "content-type": "application/json" },
    destroy: vi.fn(),
    async *[Symbol.asyncIterator]() {
      for (let i = 0; i < chunks.length; i++) {
        spec.onChunk?.(i);
        yield chunks[i] as Uint8Array;
      }
    },
  };
}

beforeEach(() => {
  mocks.responses = [];
  mocks.calls = [];
  mocks.validate.mockReset();
  mocks.request.mockReset();
  mocks.validate.mockImplementation(async (target: string) => {
    const url = new URL(target);
    if (url.hostname === "internal.example") throw new Error("restricted");
    return {
      url,
      addresses:
        url.hostname === "other.example"
          ? [{ address: "203.0.114.9", family: 4 }]
          : [
              { address: "93.184.216.34", family: 4 },
              { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
            ],
    };
  });
  mocks.request.mockImplementation(
    (url: URL, options: Record<string, unknown>, cb: (res: unknown) => void) => {
      mocks.calls.push({ url, options });
      const req = new EventEmitter() as EventEmitter & { end: () => void; destroy: () => void };
      req.end = () => {
        const spec = mocks.responses.shift();
        if (!spec) throw new Error("no fake response queued");
        cb(fakeResponse(spec));
      };
      req.destroy = vi.fn();
      return req;
    },
  );
});

describe("pinnedLookupFor", () => {
  const lookup = pinnedLookupFor("agent.example", [
    { address: "93.184.216.34", family: 4 },
    { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
  ]);

  it("answers only with the validated set, honouring family and all", async () => {
    const all = await new Promise((resolve, reject) =>
      lookup("agent.example", { all: true }, (err, addresses) =>
        err ? reject(err) : resolve(addresses),
      ),
    );
    expect(all).toEqual([
      { address: "93.184.216.34", family: 4 },
      { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
    ]);
    const v6 = await new Promise((resolve, reject) =>
      lookup("agent.example", { family: 6 }, (err, address, family) =>
        err ? reject(err) : resolve([address, family]),
      ),
    );
    expect(v6).toEqual(["2606:2800:220:1:248:1893:25c8:1946", 6]);
  });

  it("refuses any other hostname instead of resolving it", async () => {
    const err = await new Promise((resolve) =>
      lookup("rebound.internal", { all: true }, (e) => resolve(e)),
    );
    expect(err).toBeInstanceOf(Error);
  });
});

describe("readCappedBody", () => {
  it("aborts during the read and never consumes past the cap", async () => {
    let pulled = 0;
    let aborted = 0;
    async function* body() {
      for (let i = 0; i < 10; i++) {
        pulled++;
        yield new Uint8Array(40_000);
      }
    }
    expect(await readCappedBody(body(), 64 * 1024, () => aborted++)).toBeNull();
    expect(pulled).toBe(2);
    expect(aborted).toBe(1);
  });
});

describe("fetchCimdDocument", () => {
  it("connects pinned to the validated IP with SNI and Host preserved", async () => {
    mocks.responses = [{ status: 200, chunks: [jsonChunk(DOC)] }];
    expect(await fetchCimdDocument("https://agent.example/meta.json")).toEqual(DOC);
    expect(mocks.calls).toHaveLength(1);
    const { url, options } = mocks.calls[0] as (typeof mocks.calls)[number];
    expect(url.hostname).toBe("agent.example");
    expect(options["servername"]).toBe("agent.example");
    expect(options["agent"]).toBe(false);
    expect(options["rejectUnauthorized"]).toBe(true);
    expect((options["headers"] as Record<string, string>)["host"]).toBe("agent.example");
    const lookup = options["lookup"] as typeof pinnedLookupFor extends never
      ? never
      : (
          host: string,
          opts: { all: boolean },
          cb: (err: Error | null, addresses?: unknown) => void,
        ) => void;
    const addresses = await new Promise((resolve, reject) =>
      lookup("agent.example", { all: true }, (err, a) => (err ? reject(err) : resolve(a))),
    );
    expect(addresses).toEqual([
      { address: "93.184.216.34", family: 4 },
      { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
    ]);
  });

  it("hard-aborts a chunked body over 64 KiB while streaming", async () => {
    let pulled = 0;
    mocks.responses = [
      {
        status: 200,
        chunks: [new Uint8Array(40_000), new Uint8Array(40_000), new Uint8Array(40_000)],
        onChunk: () => pulled++,
      },
    ];
    expect(await fetchCimdDocument("https://agent.example/meta.json")).toBeNull();
    expect(pulled).toBe(2);
    const signal = (mocks.calls[0] as (typeof mocks.calls)[number]).options[
      "signal"
    ] as AbortSignal;
    expect(signal.aborted).toBe(true);
  });

  it("refuses a declared content-length over the cap without reading the body", async () => {
    let pulled = 0;
    mocks.responses = [
      {
        status: 200,
        headers: { "content-type": "application/json", "content-length": String(64 * 1024 + 1) },
        chunks: [jsonChunk(DOC)],
        onChunk: () => pulled++,
      },
    ];
    expect(await fetchCimdDocument("https://agent.example/meta.json")).toBeNull();
    expect(pulled).toBe(0);
  });

  it("accepts a document of exactly 64 KiB and refuses one byte more", async () => {
    const padded = (bytes: number) => {
      const base = JSON.stringify({ ...DOC, pad: "" });
      return new TextEncoder().encode(
        JSON.stringify({ ...DOC, pad: "x".repeat(bytes - base.length) }),
      );
    };
    mocks.responses = [{ status: 200, chunks: [padded(64 * 1024)] }];
    expect(await fetchCimdDocument("https://agent.example/meta.json")).toMatchObject(DOC);
    mocks.responses = [{ status: 200, chunks: [padded(64 * 1024 + 1)] }];
    expect(await fetchCimdDocument("https://agent.example/meta.json")).toBeNull();
  });

  it("revalidates and re-pins every redirect hop", async () => {
    mocks.responses = [
      { status: 302, headers: { location: "https://other.example/meta.json" } },
      { status: 200, chunks: [jsonChunk(DOC)] },
    ];
    expect(await fetchCimdDocument("https://agent.example/meta.json")).toEqual(DOC);
    expect(mocks.validate).toHaveBeenCalledTimes(2);
    expect(mocks.calls).toHaveLength(2);
    const second = mocks.calls[1] as (typeof mocks.calls)[number];
    expect(second.options["servername"]).toBe("other.example");
    expect((second.options["headers"] as Record<string, string>)["host"]).toBe("other.example");
  });

  it("never connects when a redirect target fails validation", async () => {
    mocks.responses = [
      { status: 302, headers: { location: "https://internal.example/meta.json" } },
    ];
    expect(await fetchCimdDocument("https://agent.example/meta.json")).toBeNull();
    expect(mocks.calls).toHaveLength(1);
  });
});
