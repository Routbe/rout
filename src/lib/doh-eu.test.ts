import { describe, expect, it } from "vitest";
import {
  EU_DOH_ENDPOINTS,
  decodeDohResponse,
  dohQuery,
  dohWireUrl,
  encodeDohQuery,
} from "@/shared/platform/doh-eu.server";

const nameBytes = (name: string) => [
  ...name.split(".").flatMap((l) => [l.length, ...Buffer.from(l)]),
  0,
];
function response(opts: {
  ad?: boolean;
  rcode?: number;
  qtype?: number;
  answers?: { type: number; rdata: number[] }[];
} = {}): Uint8Array<ArrayBuffer> {
  const answers = opts.answers ?? [];
  const head = [0, 0, 0x81, 0x80 | (opts.ad === false ? 0 : 0x20) | (opts.rcode ?? 0),
    0, 1, 0, answers.length, 0, 0, 0, 0];
  const qtype = opts.qtype ?? 1;
  const question = [...nameBytes("example.be"), (qtype >> 8) & 255, qtype & 255, 0, 1];
  const ans = answers.flatMap((a) => [
    0xc0, 0x0c, (a.type >> 8) & 255, a.type & 255, 0, 1, 0, 0, 0, 60,
    (a.rdata.length >> 8) & 255, a.rdata.length & 255, ...a.rdata,
  ]);
  return new Uint8Array([...head, ...question, ...ans]);
}

describe("EU DoH wire codec", () => {
  it("only EU resolvers, DO bit set, underscore labels allowed", () => {
    expect(EU_DOH_ENDPOINTS.join(" ")).not.toMatch(/cloudflare|google|5053/);
    for (const e of EU_DOH_ENDPOINTS) expect(new URL(e).port).toBe("");
    const q = encodeDohQuery("_rout.example.be", "TXT");
    expect(q[2]).toBe(0x01); // RD
    expect(q[q.length - 4]).toBe(0x80); // EDNS0 DO
    expect(dohWireUrl(EU_DOH_ENDPOINTS[0], "example.be", "A")).toContain(
      "dns.quad9.net/dns-query?dns=",
    );
    expect(() => encodeDohQuery("bad name!", "A")).toThrow();
  });
  it("decodes A/TXT/CNAME/AAAA with AD and status", () => {
    expect(decodeDohResponse(response({ answers: [{ type: 1, rdata: [192, 0, 2, 7] }] })))
      .toEqual({ status: 0, ad: true, records: [{ type: 1, data: "192.0.2.7" }] });
    const txt = decodeDohResponse(response({
      ad: false, rcode: 3, qtype: 16,
      answers: [{ type: 16, rdata: [5, ...Buffer.from("rout-"), 7, ...Buffer.from("verify=")] }],
    }));
    expect(txt).toMatchObject({ status: 3, ad: false });
    expect(txt.records[0]?.data).toBe("rout-verify=");
    expect(decodeDohResponse(response({
      qtype: 5, answers: [{ type: 5, rdata: nameBytes("edge.rout.be") }],
    })).records[0]?.data).toBe("edge.rout.be");
    expect(decodeDohResponse(response({
      qtype: 28,
      answers: [{ type: 28, rdata: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] }],
    })).records[0]?.data).toBe("2001:db8:0:0:0:0:0:1");
  });
  it("refuses malformed/truncated/non-response bytes", () => {
    expect(() => decodeDohResponse(new Uint8Array([1, 2, 3]))).toThrow();
    expect(() => decodeDohResponse(
      new Uint8Array([0, 0, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]))).toThrow(); // TC
    expect(() => decodeDohResponse(
      new Uint8Array([0, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]))).toThrow(); // QR unset
  });
  it("falls through to the second resolver, throws when all fail", async () => {
    let calls = 0;
    const result = await dohQuery("example.be", "A", {
      fetchImpl: (async () => {
        calls++;
        if (calls === 1) throw new Error("down");
        return new Response(response({ answers: [{ type: 1, rdata: [203, 0, 113, 9] }] }));
      }) as typeof fetch,
    });
    expect(result.records[0]?.data).toBe("203.0.113.9");
    await expect(dohQuery("example.be", "A", {
      fetchImpl: (async () => new Response("x", { status: 502 })) as typeof fetch,
    })).rejects.toThrow();
  });
});
