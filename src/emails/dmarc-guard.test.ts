import { describe, expect, it, afterEach } from "vitest";
import { guardExternalSender } from "./dmarc-guard";
import { AUTH_SENDER, SYSTEM_SENDER, senderFor, smtpAccount } from "./send.server";

describe("DMARC guard for external providers", () => {
  it("rewrites Brevo @rout.be senders to @send.rout.be, preserving the local part", () => {
    expect(guardExternalSender("brevo", "auth@rout.be")).toEqual({ ok: true, email: "auth@send.rout.be", rewritten: true });
    expect(guardExternalSender("brevo", "system@ROUT.BE")).toEqual({ ok: true, email: "system@send.rout.be", rewritten: true });
  });
  it("blocks Postmark @rout.be senders with a clear DMARC error", () => {
    for (const email of ["auth@rout.be", "system@rout.be"]) {
      const r = guardExternalSender("postmark", email);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error).toMatch(/DMARC.*p=reject/);
    }
  });
  it("allows explicit @send.rout.be senders for both providers", () => {
    for (const provider of ["brevo", "postmark"] as const) {
      expect(guardExternalSender(provider, "auth@send.rout.be")).toEqual({ ok: true, email: "auth@send.rout.be", rewritten: false });
    }
  });
  it("blocks lookalike and unproven domains for both providers", () => {
    for (const provider of ["brevo", "postmark"] as const) {
      for (const email of ["auth@rout.be.evil.com", "auth@evil-rout.be", "auth@sub.rout.be", "auth@example.com", "not-an-address", "a b@rout.be"]) {
        expect(guardExternalSender(provider, email).ok).toBe(false);
      }
    }
  });
});

describe("Infomaniak primary path is unchanged", () => {
  afterEach(() => { delete process.env["SMTP_PASS_AUTH"]; delete process.env["SMTP_PASS_SYSTEM"]; });
  it("keeps @rout.be senders for SMTP", () => {
    expect(senderFor("login")).toBe(AUTH_SENDER);
    expect(senderFor("payment")).toBe(SYSTEM_SENDER);
    process.env["SMTP_PASS_AUTH"] = "test-pass";
    expect(smtpAccount("auth")?.user).toBe("auth@rout.be");
  });
});
