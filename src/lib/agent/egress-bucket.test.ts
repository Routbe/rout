import { describe, expect, it } from "vitest";
import { classifyEgress, parseCidr, parseCidrList, parseIp, verifiedEdgeIp } from "./egress-bucket";

describe("egress buckets", () => {
  it("recognises provider IPv4 and IPv6 ranges, everything else stays strict", () => {
    const cidrs = parseCidrList("203.0.113.0/24, 2001:db8:abcd::/48");
    expect(classifyEgress("203.0.113.9", cidrs)).toBe("provider");
    expect(classifyEgress("203.0.114.9", cidrs)).toBe("unknown");
    expect(classifyEgress("2001:db8:abcd:1::1", cidrs)).toBe("provider");
    expect(classifyEgress("2001:db8:abce::1", cidrs)).toBe("unknown");
    expect(classifyEgress("not-an-ip", cidrs)).toBe("unknown");
    expect(classifyEgress("203.0.113.9", [])).toBe("unknown");
  });
  it("trusts only the edge-set x-real-ip, never caller-written forwarding headers", () => {
    const spoofed = new Headers({ "cf-connecting-ip": "203.0.113.9", "x-forwarded-for": "203.0.113.9" });
    expect(verifiedEdgeIp(spoofed)).toBe("unknown");
    spoofed.set("x-real-ip", "198.51.100.7");
    expect(verifiedEdgeIp(spoofed)).toBe("198.51.100.7");
    expect(verifiedEdgeIp(new Headers({ "x-real-ip": "not-an-ip" }))).toBe("unknown");
    expect(verifiedEdgeIp(new Headers())).toBe("unknown");
  });
  it("masks host bits and drops invalid entries instead of widening a bucket", () => {
    expect(parseCidr("203.0.113.77/24")?.base).toEqual(new Uint8Array([203, 0, 113, 0]));
    expect(parseCidrList("garbage, 999.0.0.0/8, 10.0.0.0/33, 10.0.0.0/8")).toHaveLength(1);
    expect(parseCidr("2001:db8::/129")).toBeNull();
  });
  it("parses IPv6 compression strictly", () => {
    expect(parseIp("::1")).toHaveLength(16);
    expect(parseIp("2001:db8::1")).toHaveLength(16);
    expect(parseIp("2001:db8:::1")).toBeNull();
    expect(parseIp("1:2:3:4:5:6:7")).toBeNull();
    expect(parseIp("::ffff:192.0.2.1")).toHaveLength(16); // mapped form, canonicalised by client-ip
  });
});
