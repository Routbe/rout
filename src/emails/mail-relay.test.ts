import { describe, expect, it } from "vitest";
import {
  MailRelayNonceCache,
  resolveMailRelayUrl,
  sendViaMailRelay,
  signMailRelayRequest,
  validateMailRelayMessage,
  verifyMailRelayRequest,
} from "./mail-relay";

const SECRET = "r".repeat(48);
const OLD_SECRET = "o".repeat(48);
const env = { ROUT_MAIL_RELAY_SECRET: SECRET };
const NOW = 1_800_000_000;
const body = JSON.stringify({ to: "a@example.org", text: "hi", correlationId: "mail_1" });

describe("mail relay payload validation", () => {
  it("accepts a typed message and refuses smuggled fields", () => {
    expect(validateMailRelayMessage(JSON.parse(body))?.to).toBe("a@example.org");
    for (const bad of [
      { ...JSON.parse(body), from: "evil@example.org" },
      { ...JSON.parse(body), headers: { "List-Unsubscribe": "<x>" } },
      { ...JSON.parse(body), templateId: 11 },
      { ...JSON.parse(body), category: "marketing-blast" },
      { ...JSON.parse(body), to: "a@example.org, b@example.org" },
      { to: "a@example.org", correlationId: "mail_1" },
      { ...JSON.parse(body), correlationId: "bad id!" },
    ]) {
      expect(validateMailRelayMessage(bad)).toBeNull();
    }
  });
});

describe("mail relay URL pinning", () => {
  it("only the internal service URL is accepted", () => {
    expect(resolveMailRelayUrl({ ROUT_MAIL_RELAY_URL: "http://rout:3000/api/internal/mail-relay" })).toContain("rout:3000");
    for (const bad of [
      "https://rout.be/api/internal/mail-relay",
      "http://rout.be:3000/api/internal/mail-relay",
      "http://rout:3001/api/internal/mail-relay",
      "http://rout:3000/api/public/mail-relay",
      "http://user:pass@rout:3000/api/internal/mail-relay",
      "http://rout:3000/api/internal/mail-relay?x=1",
      "",
    ]) {
      expect(resolveMailRelayUrl({ ROUT_MAIL_RELAY_URL: bad }), bad).toBeNull();
    }
  });
});

describe("mail relay signing", () => {
  it("verifies current, dual-verifies previous, refuses tamper/stale/replay", async () => {
    const sig = await signMailRelayRequest(SECRET, body, NOW, "nonce-0123456789abcd");
    const nonces = new MailRelayNonceCache();
    expect(await verifyMailRelayRequest(env, body, sig, NOW, nonces)).toEqual({ ok: true });
    // Replay of the exact same signed request is refused.
    expect(await verifyMailRelayRequest(env, body, sig, NOW, nonces)).toEqual({
      ok: false, reason: "replayed_nonce",
    });
    // Tampered body under a fresh nonce fails the signature.
    const sig2 = await signMailRelayRequest(SECRET, body, NOW, "nonce-0123456789abce");
    expect((await verifyMailRelayRequest(env, body.replace("hi", "yo"), sig2, NOW, new MailRelayNonceCache())).ok).toBe(false);
    // Stale timestamp fails even with a valid signature.
    const sig3 = await signMailRelayRequest(SECRET, body, NOW - 3600, "nonce-0123456789abcf");
    expect(await verifyMailRelayRequest(env, body, sig3, NOW, new MailRelayNonceCache())).toEqual({
      ok: false, reason: "stale_timestamp",
    });
    // Previous secret verifies during the rotation window; a short
    // secret never does.
    const sigOld = await signMailRelayRequest(OLD_SECRET, body, NOW, "nonce-0123456789abcg");
    expect((await verifyMailRelayRequest(
      { ROUT_MAIL_RELAY_SECRET: SECRET, ROUT_MAIL_RELAY_SECRET_PREVIOUS: OLD_SECRET },
      body, sigOld, NOW, new MailRelayNonceCache(),
    )).ok).toBe(true);
    expect((await verifyMailRelayRequest(
      { ROUT_MAIL_RELAY_SECRET: "short" }, body, sig, NOW, new MailRelayNonceCache(),
    )).ok).toBe(false);
    expect(await verifyMailRelayRequest({}, body, sig, NOW, new MailRelayNonceCache())).toEqual({
      ok: false, reason: "unconfigured",
    });
  });

  it("client signs, posts once, and never falls back on failure", async () => {
    const calls: { url: string; headers: Record<string, string> }[] = [];
    const okFetch = (async (url: string, init: RequestInit) => {
      calls.push({ url: String(url), headers: init.headers as Record<string, string> });
      return new Response("{}", { status: 200 });
    }) as typeof fetch;
    const relayEnv = {
      ROUT_MAIL_RELAY_URL: "http://rout:3000/api/internal/mail-relay",
      ROUT_MAIL_RELAY_SECRET: SECRET,
    };
    const msg = { to: "a@example.org", text: "hi", correlationId: "mail_2" };
    expect(await sendViaMailRelay(relayEnv, msg, 1000, okFetch)).toEqual({ sent: true });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.headers["x-rout-relay-signature"]).toBeTruthy();

    const downFetch = (async () => { throw new Error("ECONNREFUSED"); }) as typeof fetch;
    const failed = await sendViaMailRelay(relayEnv, msg, 1000, downFetch);
    expect(failed.sent).toBe(false);
    expect(failed.error).toContain("geen fallback");
    // Unconfigured client refuses before any network call.
    expect((await sendViaMailRelay({}, msg, 1000, okFetch)).sent).toBe(false);
    expect(calls).toHaveLength(1);
  });
});
