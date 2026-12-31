import { describe, it, expect, vi, beforeEach } from "vitest";

const state = vi.hoisted(() => ({ failNextInsert: false, unavailable: false, ddlCalls: 0 }));
const used = new Set<string>();
vi.mock("@/shared/platform/neon", () => ({
  withDbContext: (_ctx: unknown, fn: () => unknown) => fn(),
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => {
    const q = strings.join("?");
    if (/create table/i.test(q)) {
      state.ddlCalls += 1;
      return Promise.reject(new Error("DDL forbidden for rout_app"));
    }
    if (q.includes("rout_altcha_verify_and_burn")) {
      if (state.unavailable) return Promise.reject(new Error("replay store unavailable"));
      if (state.failNextInsert) {
        state.failNextInsert = false;
        return Promise.reject(new Error("transient gateway blip"));
      }
      const sig = values[0] as string;
      if (used.has(sig)) return Promise.resolve([{ r: "replayed" }]);
      used.add(sig);
      return Promise.resolve([{ r: "ok" }]);
    }
    return Promise.resolve([]);
  },
}));

process.env["ALTCHA_HMAC_KEY"] = "test-key-test-key-test-key";
const { createAltchaChallenge, verifyAltcha } = await import("@/lib/altcha.server");

async function solve(ch: { v: 2; algorithm: string; challenge: string; salt: string; signature: string; tier: 0 | 1 | 2 }) {
  const { powSolve, POW_TIERS } = await import("@/lib/pow-wasm/host");
  const nonce = await powSolve(Uint8Array.from(Buffer.from(ch.challenge, "hex")), POW_TIERS[ch.tier]!);
  if (nonce === null) throw new Error("unsolved");
  return Buffer.from(JSON.stringify({ v: 2, algorithm: ch.algorithm, challenge: ch.challenge, salt: ch.salt, signature: ch.signature, nonce: nonce.toString() })).toString("base64");
}

describe("memory-hard proof-of-work (altcha replay store)", () => {
  beforeEach(() => {
    used.clear();
    state.failNextInsert = false;
    state.unavailable = false;
    state.ddlCalls = 0;
  });
  it("rejects missing or malformed proof", async () => {
    expect((await verifyAltcha(null)).ok).toBe(false);
    expect((await verifyAltcha("not-base64-json")).ok).toBe(false);
  });
  it("accepts a valid proof once, rejects replay", async () => {
    const proof = await solve(await createAltchaChallenge());
    expect(await verifyAltcha(proof)).toEqual({ ok: true });
    expect(await verifyAltcha(proof)).toEqual({ ok: false, reason: "replayed" });
    expect(state.ddlCalls).toBe(0);
  });
  it("rejects expired proof", async () => {
    const proof = await solve(await createAltchaChallenge());
    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + 10 * 60_000);
    expect((await verifyAltcha(proof)).ok).toBe(false);
    vi.useRealTimers();
  });
  it("rejects a tampered number and an easy proof when hard is required", async () => {
    const ch = await createAltchaChallenge();
    const p = JSON.parse(Buffer.from(await solve(ch), "base64").toString());
    p.nonce = "999999999";
    expect((await verifyAltcha(Buffer.from(JSON.stringify(p)).toString("base64"))).ok).toBe(false);
    expect(await verifyAltcha(await solve(await createAltchaChallenge()), { requireHard: true })).toEqual({ ok: false, reason: "too_easy" });
  });
  it("retries a transient replay-store failure once instead of failing the sign-in", async () => {
    const proof = await solve(await createAltchaChallenge());
    state.failNextInsert = true;
    expect(await verifyAltcha(proof)).toEqual({ ok: true });
  });
  it("never accepts a proof when replay protection cannot be persisted", async () => {
    const proof = await solve(await createAltchaChallenge());
    state.unavailable = true;
    expect(await verifyAltcha(proof)).toEqual({ ok: false, reason: "store_unavailable" });
    state.unavailable = false;
    expect(await verifyAltcha(proof)).toEqual({ ok: true });
    expect(await verifyAltcha(proof)).toEqual({ ok: false, reason: "replayed" });
  });
  it("binds the proof to origin host, action and egress bucket", async () => {
    const { powBindingFor } = await import("@/lib/altcha.server");
    const req = new Request("https://rout.be/login", { headers: { "x-real-ip": "198.51.100.7" } });
    const binding = await powBindingFor(req, "auth");
    const proof = await solve(await createAltchaChallenge({ binding }));
    const otherHost = new Request("https://evil.example/login", { headers: { "x-real-ip": "198.51.100.7" } });
    expect(await verifyAltcha(proof, { request: otherHost, action: "auth" })).toEqual({ ok: false, reason: "binding_mismatch" });
    expect(await verifyAltcha(proof, { request: req, action: "form" })).toEqual({ ok: false, reason: "binding_mismatch" });
    const otherNet = new Request("https://rout.be/login", { headers: { "x-real-ip": "203.0.113.9" } });
    expect(await verifyAltcha(proof, { request: otherNet, action: "auth" })).toEqual({ ok: false, reason: "binding_mismatch" });
    // Same /24 egress network, different host address: still valid, once.
    const sameNet = new Request("https://rout.be/login", { headers: { "x-real-ip": "198.51.100.200" } });
    expect(await verifyAltcha(proof, { request: sameNet, action: "auth" })).toEqual({ ok: true });
    expect(await verifyAltcha(proof, { request: sameNet, action: "auth" })).toEqual({ ok: false, reason: "replayed" });
  });
});
