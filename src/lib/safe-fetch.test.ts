import { afterEach, describe, expect, it, vi } from "vitest";
import {
  assertPublicHost,
  ipBlocked,
  resolvePublicHost,
  safePublicFetch,
} from "./safe-fetch.server";

describe("SSRF guard", () => {
  it.each([
    "127.0.0.1",
    "10.1.2.3",
    "192.168.1.1",
    "172.16.0.1",
    "169.254.169.254",
    "0.0.0.0",
    "::1",
    "fd00::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:0:7f00:1",
    "::ffff:0:169.254.169.254",
    "::127.0.0.1",
    "::10.0.0.1",
    "::169.254.169.254",
    "4000::1",
    "3fff::1",
  ])("blocks internal address %s", (ip) => expect(ipBlocked(ip)).toBe(true));
  it("allows a public address", () => expect(ipBlocked("93.184.216.34")).toBe(false));
  it.each([
    "192.0.2.1",
    "198.51.100.1",
    "203.0.113.1",
    "010.0.0.1",
    "fec0::1",
    "100::1",
    "2001:db8::1",
    "2001::1",
    "2002:7f00:1::1",
    "64:ff9b::127.0.0.1",
    "ff02::1",
    "not-an-ip",
    "999.1.1.1",
  ])("blocks reserved/malformed address %s", (ip) => expect(ipBlocked(ip)).toBe(true));
  it.each(["2606:2800:220:1:248:1893:25c8:1946", "2002:5db8:d822::1"])(
    "allows public IPv6 %s",
    (ip) => expect(ipBlocked(ip)).toBe(false),
  );
  it.each([
    "localhost",
    "printer.local",
    "metadata.internal",
    "169.254.169.254",
    "2130706433",
    "0x7f000001",
  ])("refuses host %s without any request", async (host) =>
    expect(await assertPublicHost(host)).toBe(false),
  );
  it("refuses non-http schemes", async () => {
    expect(await safePublicFetch(new URL("file:///etc/passwd"))).toBeNull();
    expect(await safePublicFetch(new URL("gopher://example.com"))).toBeNull();
  });
  it("refuses the cloud metadata endpoint", async () => {
    expect(await safePublicFetch(new URL("http://169.254.169.254/latest/meta-data"))).toBeNull();
    expect(await safePublicFetch(new URL("https://169.254.169.254/latest/meta-data"))).toBeNull();
  });
  it("is https:443 only — no http, no alternate ports", async () => {
    expect(await safePublicFetch(new URL("http://example.org/"))).toBeNull();
    expect(await safePublicFetch(new URL("https://example.org:8443/"))).toBeNull();
  });
});

describe("resolvePublicHost (validated address set for IP pinning)", () => {
  afterEach(() => vi.unstubAllGlobals());

  // RFC 8484 wire mock: decode the qtype from the ?dns= query and
  // answer with a hand-built wire response (EU DoH has no JSON API).
  function wire(qtype: number, status: number,
                records: [number, string][]): Response {
    const name = "agent.example".split(".")
      .flatMap((l) => [l.length, ...Buffer.from(l)]);
    const rdata = (type: number, data: string): number[] => {
      if (type === 1) return data.split(".").map(Number);
      const [head, tail] = data.split("::");
      const hg = head ? head.split(":") : [];
      const tg = tail ? tail.split(":") : [];
      const groups = [...hg, ...Array(8 - hg.length - tg.length).fill("0"), ...tg];
      return groups.flatMap((g) => {
        const v = parseInt(g, 16);
        return [(v >> 8) & 255, v & 255];
      });
    };
    const ans = records.flatMap(([type, data]) => {
      const rd = rdata(type, data);
      return [0xc0, 0x0c, (type >> 8) & 255, type & 255, 0, 1, 0, 0, 0, 60,
        (rd.length >> 8) & 255, rd.length & 255, ...rd];
    });
    const bytes = new Uint8Array([
      0, 0, 0x81, 0xa0 | status, 0, 1,
      (records.length >> 8) & 255, records.length & 255, 0, 0, 0, 0,
      ...name, 0, (qtype >> 8) & 255, qtype & 255, 0, 1, ...ans,
    ]);
    return new Response(bytes, { headers: { "content-type": "application/dns-message" } });
  }
  function doh(answers: Record<string, unknown>) {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        const dns = new URL(input).searchParams.get("dns") ?? "";
        const query = Buffer.from(dns, "base64url");
        const qtype = (query[query.length - 15]! << 8) | query[query.length - 14]!;
        const type = qtype === 1 ? "A" : "AAAA";
        const answer = answers[type] as
          | { Status: number; Answer?: { type: number; data: string }[] }
          | Error | number;
        if (answer instanceof Error) throw answer;
        if (typeof answer === "number") return new Response("nope", { status: answer });
        return wire(qtype, answer.Status,
          (answer.Answer ?? []).map((a) => [a.type, a.data] as [number, string]));
      }),
    );
  }
  const ok = (records: [number, string][]) => ({
    Status: 0,
    Answer: records.map(([type, data]) => ({ type, data })),
  });

  it("returns every validated answer, deduplicated", async () => {
    doh({
      A: ok([
        [1, "93.184.216.34"],
        [1, "93.184.216.34"],
      ]),
      AAAA: ok([[28, "2606:2800:220:1:248:1893:25c8:1946"]]),
    });
    expect(await resolvePublicHost("agent.example")).toEqual([
      { address: "93.184.216.34", family: 4 },
      { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
    ]);
  });

  it("fails closed when one family cannot be checked (partial DoH failure)", async () => {
    doh({ A: ok([[1, "93.184.216.34"]]), AAAA: new Error("doh down") });
    expect(await resolvePublicHost("agent.example")).toBeNull();
    doh({ A: ok([[1, "93.184.216.34"]]), AAAA: 503 });
    expect(await resolvePublicHost("agent.example")).toBeNull();
    doh({ A: ok([[1, "93.184.216.34"]]), AAAA: { Status: 2 } });
    expect(await resolvePublicHost("agent.example")).toBeNull();
  });

  it("one blocked answer poisons the whole set", async () => {
    doh({ A: ok([[1, "93.184.216.34"]]), AAAA: ok([[28, "fd00::1"]]) });
    expect(await resolvePublicHost("agent.example")).toBeNull();
    doh({
      A: ok([
        [1, "93.184.216.34"],
        [1, "169.254.169.254"],
      ]),
      AAAA: ok([]),
    });
    expect(await resolvePublicHost("agent.example")).toBeNull();
  });

  it("no answers, literal private IPs and trailing-dot local names are refused", async () => {
    doh({ A: ok([]), AAAA: ok([]) });
    expect(await resolvePublicHost("agent.example")).toBeNull();
    expect(await resolvePublicHost("127.0.0.1")).toBeNull();
    expect(await resolvePublicHost("printer.local.")).toBeNull();
    expect(await resolvePublicHost("93.184.216.34")).toEqual([
      { address: "93.184.216.34", family: 4 },
    ]);
  });
});
