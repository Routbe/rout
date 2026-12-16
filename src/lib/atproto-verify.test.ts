import { afterEach, describe, expect, it, vi } from "vitest";
vi.mock("@/lib/security/ssrf-guard.server", () => ({ pinnedOutboundFetch: (url: string, init?: RequestInit) => fetch(url, init) }));
import { AT_NETWORKS, didFromTxt, normalizeAtHandle, verifyAtHandle } from "./atproto-verify.server";

describe("AT Protocol handles", () => {
  it("bare Wsocial name gets the wsocial.eu domain", () =>
    expect(normalizeAtHandle("jona", AT_NETWORKS.wsocial)).toBe("jona.wsocial.eu"));
  it("bare Bluesky name gets bsky.social", () =>
    expect(normalizeAtHandle("@Jona", AT_NETWORKS.bluesky)).toBe("jona.bsky.social"));
  it("rejects garbage", () => expect(normalizeAtHandle("a b", AT_NETWORKS.bluesky)).toBeNull());
});


/** RFC 8484 wire TXT answer (EU DoH), as decodeDohResponse expects. */
function txtWire(txt: string): Response {
  const name = "_atproto.example.be".split(".")
    .flatMap((l) => [l.length, ...Buffer.from(l)]);
  const rdata = [txt.length, ...Buffer.from(txt)];
  const bytes = new Uint8Array([
    0, 0, 0x81, 0xa0, 0, 1, 0, 1, 0, 0, 0, 0,
    ...name, 0, 0, 16, 0, 1,
    0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60,
    (rdata.length >> 8) & 255, rdata.length & 255, ...rdata,
  ]);
  return new Response(bytes, { headers: { "content-type": "application/dns-message" } });
}

describe("AT ownership proofs", () => {
  afterEach(() => vi.unstubAllGlobals());
  it.each(["anna.rout.be", "anna.u.rout.be", "anna.r.rout.be"])("verifies %s against its resolved account", async (host) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(txtWire("did=did:plc:abc123")).mockResolvedValueOnce(new Response(JSON.stringify({ handle: host }))));
    expect(await verifyAtHandle("bluesky", host, "anna")).toEqual({ ok: true, did: "did:plc:abc123", handle: host, network: "bluesky" });
  });
  it("rejects a nested lookalike without a bio proof", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(txtWire("did=did:plc:abc123")).mockResolvedValueOnce(new Response(JSON.stringify({ handle: "other.anna.rout.be", description: "https://rout.be/annabel" }))));
    expect(await verifyAtHandle("bluesky", "other.anna.rout.be", "anna")).toEqual({ ok: false, reason: "link_missing" });
  });
  it("joins segmented TXT strings", () => {
    expect(didFromTxt('"did=did:plc:" "abc123"')).toBe("did:plc:abc123");
  });
  it("rejects malformed TXT", () => {
    expect(didFromTxt('"did=did:plc:abc123" junk')).toBeNull();
    expect(didFromTxt('"did=not-a-did"')).toBeNull();
  });
});
