import { describe, expect, it } from "vitest";
import { classifyDrift, ipPrefix, userAgentFamily } from "./session-binding";

describe("ipPrefix", () => {
  it("buckets IPv4 by /24 and IPv6 by /48", () => {
    expect(ipPrefix("203.0.113.7")).toBe("203.0.113.0/24");
    expect(ipPrefix("203.0.114.7")).toBe("203.0.114.0/24");
    expect(ipPrefix("2001:db8:abcd:1234::1")).toBe("2001:db8:abcd::/48");
    expect(ipPrefix("2001:db8:abce::1")).toBe("2001:db8:abce::/48");
  });
  it("treats IPv4-mapped IPv6 as the IPv4 client", () => {
    expect(ipPrefix("::ffff:203.0.113.7")).toBe("203.0.113.0/24");
  });
  it("refuses malformed addresses", () => {
    expect(ipPrefix("not-an-ip")).toBeNull();
    expect(ipPrefix("")).toBeNull();
    expect(ipPrefix(null)).toBeNull();
    expect(ipPrefix("010.0.0.1")).toBeNull();
  });
});

describe("userAgentFamily", () => {
  it("is version-free browser + OS", () => {
    expect(
      userAgentFamily(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0 Safari/537.36",
      ),
    ).toBe("chrome/macos");
    expect(
      userAgentFamily(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
      ),
    ).toBe("chrome/macos");
    expect(
      userAgentFamily(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1",
      ),
    ).toBe("safari/ios");
    expect(
      userAgentFamily(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
      ),
    ).toBe("firefox/windows");
    expect(userAgentFamily("")).toBe("unknown");
    expect(userAgentFamily(null)).toBe("unknown");
  });
});

describe("classifyDrift", () => {
  const anchor = { ipPrefixHash: "hash-home", uaFamily: "chrome/macos" };
  it("ok in the same context", () => {
    expect(classifyDrift(anchor, { uaFamily: "chrome/macos", ipPrefixHash: "hash-home" })).toBe(
      "ok",
    );
  });
  it("soft when only the network moved", () => {
    expect(
      classifyDrift(anchor, { uaFamily: "chrome/macos", ipPrefixHash: "hash-elsewhere" }),
    ).toBe("soft");
  });
  it("hard when the browser family changed, even on the same network", () => {
    expect(classifyDrift(anchor, { uaFamily: "firefox/windows", ipPrefixHash: "hash-home" })).toBe(
      "hard",
    );
  });
  it("hard when the request context is unverifiable against a known anchor", () => {
    expect(classifyDrift(anchor, { uaFamily: "chrome/macos", ipPrefixHash: null })).toBe("hard");
  });
  it("network check skipped when the session was created without a verifiable IP", () => {
    expect(
      classifyDrift(
        { ipPrefixHash: null, uaFamily: "chrome/macos" },
        { uaFamily: "chrome/macos", ipPrefixHash: "hash-x" },
      ),
    ).toBe("ok");
    expect(
      classifyDrift(
        { ipPrefixHash: null, uaFamily: "chrome/macos" },
        { uaFamily: "safari/ios", ipPrefixHash: null },
      ),
    ).toBe("hard");
  });
});
