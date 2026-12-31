import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  query: vi.fn<(sql: string, args: unknown[]) => Promise<{ rows: Array<{ r: unknown }> }>>(),
  dns: vi.fn(),
}));
vi.mock("@/shared/platform/neon", () => ({ runQuery: mocks.query, withDbContext: (_ctx: unknown, fn: () => unknown) => fn() }));
vi.mock("./dns-verifier.server", () => ({ checkDnsTxt: mocks.dns, checkWellKnown: mocks.dns }));
import { adminDecide, attestationSweep, submitEvidence } from "./attestation.server";

const WS = "11111111-2222-4333-8444-555555555555";
const REVIEW = "aaaaaaaa-2222-4333-8444-555555555555";

beforeEach(() => { mocks.query.mockReset(); mocks.dns.mockReset(); });
afterEach(() => vi.unstubAllEnvs());

describe("trust orchestration boundaries", () => {
  it("stores only sealed evidence and wipes the caller's bytes before the database call", async () => {
    vi.stubEnv("ROUT_EVIDENCE_KEK", "A".repeat(64));
    const bytes = new TextEncoder().encode("%PDF-1.7 secret document\n%%EOF");
    mocks.query.mockImplementation(async (sql, args) => {
      expect(sql).toContain("rout_trust_evidence_submit");
      expect(bytes.every((b) => b === 0)).toBe(true);
      const ciphertext = args[7];
      expect(ciphertext).toBeInstanceOf(Uint8Array);
      if (!(ciphertext instanceof Uint8Array)) throw new Error("Expected sealed bytes");
      expect(new TextDecoder().decode(ciphertext.subarray(0, 4))).toBe("REV2");
      expect(new TextDecoder().decode(ciphertext)).not.toContain("secret document");
      return { rows: [{ r: { ok: true } }] };
    });
    expect((await submitEvidence({ workspaceId: WS, subject: "mandate_proven", kind: "kbo_extract", mime: "application/pdf", bytes })).ok).toBe(true);
  });
  it("keeps plaintext wiped when the database rejects an upload", async () => {
    vi.stubEnv("ROUT_EVIDENCE_KEK", "A".repeat(64));
    const bytes = new TextEncoder().encode("%PDF-1.7 secret\n%%EOF");
    mocks.query.mockRejectedValue(new Error("database_unavailable"));
    await expect(submitEvidence({ workspaceId: WS, subject: "mandate_proven", kind: "kbo_extract", mime: "application/pdf", bytes })).rejects.toThrow("database_unavailable");
    expect(bytes.every((b) => b === 0)).toBe(true);
  });
  it("blocks an administrator decision when the audit chain is broken", async () => {
    mocks.query.mockResolvedValue({ rows: [{ r: "broken_event" }] });
    expect(await adminDecide(REVIEW, true, null, "s".repeat(22))).toEqual({ result: "audit_chain_broken" });
    expect(mocks.query).toHaveBeenCalledTimes(1);
    expect(mocks.query.mock.calls[0]?.[0]).toContain("rout_trust_events_verify");
  });
  it("does not report an unvalidated DNS reply as a failing seal", async () => {
    mocks.query.mockResolvedValueOnce({ rows: [{ r: [{ id: REVIEW, workspaceId: WS, domain: "example.be", kind: "dns_txt", nonce: "a".repeat(32) }] }] })
      .mockResolvedValueOnce({ rows: [{ r: {} }] });
    mocks.dns.mockResolvedValue({ status: "error", reason: "dnssec_required" });
    const result = await attestationSweep();
    expect(result.domains).toEqual({ checked: 1, ok: 0, failing: 0, lapsed: 0, skipped: 1 });
    expect(mocks.query).toHaveBeenCalledTimes(2);
    expect(mocks.query.mock.calls.some(([sql]) => sql.includes("rout_trust_domain_report"))).toBe(false);
  });
});