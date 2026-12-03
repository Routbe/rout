import { describe, expect, it, vi } from "vitest";
import { checkDnsTxt, interpretDoh } from "./dns-verifier.server";
import { checkVat } from "./vies-gleif.server";

const WS = "11111111-2222-4333-8444-555555555555";
const NONCE = "0123456789abcdef0123456789abcdef";
const WANT = `${WS}:${NONCE}`;

describe("DNSSEC authenticated absence", () => {
  it.each([{}, { AD: false }])("refuses unauthenticated NXDOMAIN: %j", (flags) => {
    expect(interpretDoh({ Status: 3, ...flags }, WANT)).toEqual({ status: "error", reason: "dnssec_required" });
  });
  it("refuses unauthenticated missing TXT rather than lapsing a seal", () => {
    expect(interpretDoh({ Status: 0, AD: false, Answer: [] }, WANT)).toEqual({ status: "error", reason: "dnssec_required" });
  });
  it("accepts authenticated absence", () => {
    expect(interpretDoh({ Status: 0, AD: true, Answer: [] }, WANT)).toEqual({ status: "absent", reason: "no_record" });
  });
  it("accepts authenticated mismatches as absence", () => {
    expect(interpretDoh({ Status: 0, AD: true, Answer: [{ type: 16, data: '"other"' }] }, WANT)).toEqual({ status: "absent", reason: "value_mismatch" });
  });
  it("tries the next resolver after an unvalidated answer", async () => {
    const send = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ Status: 3, AD: false }))
      .mockResolvedValueOnce(Response.json({ Status: 0, AD: true, Answer: [{ type: 16, data: `"${WANT}"` }] }));
    expect(await checkDnsTxt("example.be", WS, NONCE, send)).toEqual({ status: "present" });
    expect(send).toHaveBeenCalledTimes(2);
  });
  it("leaves the seal unchanged when every resolver fails validation", async () => {
    const send = vi.fn<typeof fetch>().mockImplementation(async () => Response.json({ Status: 3, AD: false }));
    expect(await checkDnsTxt("example.be", WS, NONCE, send)).toEqual({ status: "error", reason: "dnssec_required" });
  });
});

describe("VIES explicit boolean proof", () => {
  it.each([
    { isValid: "false" }, { isValid: 1 }, {}, null,
    { isValid: true, valid: false }, { isValid: true, userError: "INVALID" },
    { isValid: false, userError: "VALID" },
  ])("refuses malformed or contradictory results: %j", async (body) => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(Response.json(body));
    expect(await checkVat("BE0403170701", "p".repeat(40), send)).toEqual({ ok: false, reason: "register_unavailable" });
  });
  it("returns not-found only for an explicit valid negative result", async () => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ isValid: false }));
    expect(await checkVat("BE0403170701", "p".repeat(40), send)).toEqual({ ok: false, reason: "not_found" });
  });
  it("preserves successful legacy boolean responses", async () => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ valid: true, name: null }));
    const result = await checkVat("BE0403170701", "p".repeat(40), send);
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.nullifier).toHaveLength(32);
  });
});