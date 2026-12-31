import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/shared/platform/neon", () => ({ sql: vi.fn() }));
import { checkDomainDns, queryWithDnssec } from "./domains.server";

// EU DoH wire mock: decode the ?dns= question, answer in wire format.
function wireAnswer(url: string, answers: Record<string, { AD: boolean; data: string[] }>) {
  const u = new URL(url);
  expect(u.hostname).toBe("unfiltered.joindns4.eu");
  const q = Buffer.from(u.searchParams.get("dns")!, "base64url");
  const labels: string[] = [];
  let pos = 12;
  while (q[pos] !== 0) { labels.push(q.subarray(pos + 1, pos + 1 + q[pos]!).toString()); pos += 1 + q[pos]!; }
  const qtype = (q[pos + 1]! << 8) | q[pos + 2]!;
  const typeName = { 1: "A", 5: "CNAME", 16: "TXT" }[qtype as 1 | 5 | 16];
  const a = answers[`${labels.join(".")}|${typeName}`];
  const rdata = (d: string) => typeName === "CNAME"
    ? [...d.replace(/\.$/, "").split(".").flatMap((l) => [l.length, ...Buffer.from(l)]), 0]
    : typeName === "A" ? d.split(".").map(Number)
    : [Buffer.byteLength(d), ...Buffer.from(d)];
  const records = (a?.data ?? []).map((d) => {
    const r = rdata(d);
    return [0xc0, 0x0c, (qtype >> 8) & 255, qtype & 255, 0, 1, 0, 0, 0, 60,
      (r.length >> 8) & 255, r.length & 255, ...r];
  }).flat();
  return new Uint8Array([0, 0, 0x81, 0x80 | (a?.AD ? 0x20 : 0), 0, 1,
    0, (a?.data ?? []).length, 0, 0, 0, 0,
    ...q.subarray(12, pos + 5), ...records]);
}
function doh(answers: Record<string, { AD: boolean; data: string[] }>) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(wireAnswer(url, answers))));
}
afterEach(() => vi.unstubAllGlobals());

describe("DNSSEC-required domain verification", () => {
  it("reports the AD bit of the resolver", async () => {
    doh({ "_rout.signed.be|TXT": { AD: true, data: ["tok"] } });
    expect(await queryWithDnssec("_rout.signed.be", "TXT")).toEqual({ records: ["tok"], dnssec: true, status: 0 });
  });

  it("verifies only a DNSSEC-validated ownership record", async () => {
    doh({ "_rout.signed.be|TXT": { AD: true, data: ["rout-verify=tok"] }, "signed.be|CNAME": { AD: true, data: ["edge.rout.be."] } });
    const ok = await checkDomainDns("signed.be", "tok", "edge.rout.be");
    expect(ok).toMatchObject({ txtFound: true, dnssecMissing: false, cnameFound: true });
  });

  it("strict mode throws on resolver failure instead of reporting missing records (M5)", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("upstream down", { status: 502 })));
    await expect(checkDomainDns("signed.be", "tok", "edge.rout.be", { strict: true })).rejects.toThrow();
    // Non-strict (manual check) keeps the soft behaviour.
    const soft = await checkDomainDns("signed.be", "tok", "edge.rout.be");
    expect(soft.txtFound).toBe(false);
  });

  it("rejects lookalike CNAME targets and foreign A records", async () => {
    for (const target of ["evil.edge.rout.be.", "edge.rout.be.evil.example.", "cname.vercel-dns.com.", "links.rout.app."]) {
      doh({ "_rout.signed.be|TXT": { AD: true, data: ["rout-verify=tok"] }, "signed.be|CNAME": { AD: true, data: [target] } });
      const r = await checkDomainDns("signed.be", "tok", "edge.rout.be");
      expect(r.cnameFound, target).toBe(false);
    }
    // Apex flattening: A must be exactly the edge's own DNSSEC-validated set.
    doh({ "_rout.signed.be|TXT": { AD: true, data: ["rout-verify=tok"] },
      "signed.be|A": { AD: true, data: ["203.0.113.8"] },
      "edge.rout.be|A": { AD: true, data: ["203.0.113.7"] } });
    expect((await checkDomainDns("signed.be", "tok", "edge.rout.be")).cnameFound).toBe(false);
    doh({ "_rout.signed.be|TXT": { AD: true, data: ["rout-verify=tok"] },
      "signed.be|A": { AD: true, data: ["203.0.113.7"] },
      "edge.rout.be|A": { AD: true, data: ["203.0.113.7"] } });
    expect((await checkDomainDns("signed.be", "tok", "edge.rout.be")).cnameFound).toBe(true);
    // Unsigned edge answer proves nothing.
    doh({ "_rout.signed.be|TXT": { AD: true, data: ["rout-verify=tok"] },
      "signed.be|A": { AD: true, data: ["203.0.113.7"] },
      "edge.rout.be|A": { AD: false, data: ["203.0.113.7"] } });
    expect((await checkDomainDns("signed.be", "tok", "edge.rout.be")).cnameFound).toBe(false);
  });

  it("refuses the same record from an unsigned zone and says why", async () => {
    doh({ "_rout.plain.be|TXT": { AD: false, data: ["rout-verify=tok"] }, "plain.be|CNAME": { AD: false, data: ["edge.rout.be."] } });
    const r = await checkDomainDns("plain.be", "tok", "edge.rout.be");
    expect(r).toMatchObject({ txtFound: false, dnssecMissing: true });
  });
});
