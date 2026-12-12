import { describe, expect, it, afterEach, vi } from "vitest";
import { guardExternalSender } from "./dmarc-guard";
import { mailProvider } from "./brevo-driver";
import { AUTH_SENDER, SYSTEM_SENDER, isMailConfigured, sendMail, senderFor, smtpAccount } from "./send.server";

describe("DMARC guard for the Brevo fallback", () => {
  it("rewrites Brevo @rout.be senders to @send.rout.be, preserving the local part", () => {
    expect(guardExternalSender("auth@rout.be")).toEqual({ ok: true, email: "auth@send.rout.be", rewritten: true });
    expect(guardExternalSender("system@ROUT.BE")).toEqual({ ok: true, email: "system@send.rout.be", rewritten: true });
  });
  it("allows explicit @send.rout.be senders unchanged", () => {
    expect(guardExternalSender("auth@send.rout.be")).toEqual({ ok: true, email: "auth@send.rout.be", rewritten: false });
  });
  it("blocks lookalike and unproven domains fail-closed", () => {
    for (const email of ["auth@rout.be.evil.com", "auth@evil-rout.be", "auth@sub.rout.be", "auth@example.com", "not-an-address", "a b@rout.be"]) {
      const r = guardExternalSender(email);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error).toMatch(/DMARC/);
    }
  });
});

describe("legacy Postmark is removed, fail-closed", () => {
  afterEach(() => { delete process.env["MAIL_PROVIDER"]; vi.unstubAllGlobals(); });
  it("MAIL_PROVIDER=postmark selects the removed provider and is never configured", () => {
    process.env["MAIL_PROVIDER"] = "postmark";
    expect(mailProvider()).toBe("postmark");
    expect(isMailConfigured()).toBe(false);
  });
  it("sendMail with MAIL_PROVIDER=postmark errors and sends nothing", async () => {
    process.env["MAIL_PROVIDER"] = "postmark";
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const r = await sendMail({ to: "a@example.com", subject: "Code", text: "123456", category: "login", skipAdminAlert: true });
    expect(r.sent).toBe(false);
    expect(r.error).toMatch(/postmark.*verwijderd/i);
    expect(fetchMock).not.toHaveBeenCalled();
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
