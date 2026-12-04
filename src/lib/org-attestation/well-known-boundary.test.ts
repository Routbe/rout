import { describe, expect, it, vi } from "vitest";
import { checkWellKnown } from "./dns-verifier.server";

const WS = "11111111-2222-4333-8444-555555555555";
const NONCE = "0123456789abcdef0123456789abcdef";
const allowed = async (url: string) => new URL(url);

describe("well-known proof outbound boundary", () => {
  it.each(["localhost", "metadata.internal", "example.be@127.0.0.1"])("the real guard refuses %s before fetching", async (domain) => {
    const send = vi.fn<typeof fetch>();
    expect((await checkWellKnown(domain, WS, NONCE, send)).status).toBe("error");
    expect(send).not.toHaveBeenCalled();
  });
  it("refuses a restricted destination before fetching and keeps existing seals unchanged", async () => {
    const send = vi.fn<typeof fetch>();
    const deny = vi.fn(async () => { throw new Error("restricted_destination"); });
    expect((await checkWellKnown("example.be", WS, NONCE, send, deny)).status).toBe("error");
    expect(send).not.toHaveBeenCalled();
    expect(deny).toHaveBeenCalledTimes(1);
  });
  it("validates the exact proof URL and refuses redirects", async () => {
    const validate = vi.fn(allowed);
    const send = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 302, headers: { location: "https://other.example/" } }));
    expect(await checkWellKnown("example.be", WS, NONCE, send, validate)).toEqual({ status: "absent", reason: "redirect_refused" });
    expect(validate.mock.calls[0]?.[0]).toBe("https://example.be/.well-known/rout.json");
    expect(send.mock.calls[0]?.[1]?.redirect).toBe("manual");
    expect(send).toHaveBeenCalledTimes(1);
  });
  it("reads a bounded matching proof", async () => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ rout: `${WS}:${NONCE}` }));
    expect(await checkWellKnown("example.be", WS, NONCE, send, allowed)).toEqual({ status: "present" });
  });
  it("cancels an oversized stream even without a content-length header", async () => {
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new Uint8Array(4097)); }, cancel,
    });
    const send = vi.fn<typeof fetch>().mockResolvedValue(new Response(stream));
    expect(await checkWellKnown("example.be", WS, NONCE, send, allowed)).toEqual({ status: "absent", reason: "too_large" });
    expect(cancel).toHaveBeenCalledTimes(1);
  });
  it("refuses a declared oversized body before reading", async () => {
    const cancel = vi.fn();
    const send = vi.fn<typeof fetch>().mockResolvedValue(new Response(new ReadableStream({ cancel }), { headers: { "content-length": "4097" } }));
    expect(await checkWellKnown("example.be", WS, NONCE, send, allowed)).toEqual({ status: "absent", reason: "too_large" });
    expect(cancel).toHaveBeenCalledTimes(1);
  });
  it("keeps lookup failures distinct from absent records", async () => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 503 }));
    expect(await checkWellKnown("example.be", WS, NONCE, send, allowed)).toEqual({ status: "error", reason: "http_503" });
  });
});