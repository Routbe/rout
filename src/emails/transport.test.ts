import { describe, expect, it } from "vitest";
import { resolveMailTransport, transportConfigured } from "./transport";

const ik = { SMTP_PASS_AUTH: "a", SMTP_PASS_SYSTEM: "s" };
const direct = {
  MAIL_TRANSPORT: "6a-direct", MAIL_6A_SMTP_HOST: "mx1.rout.be",
  MAIL_6A_PASS_AUTH: "a", MAIL_6A_PASS_SYSTEM: "s",
};

describe("mail transport layer (6A exit)", () => {
  it("defaults to infomaniak-smtp with the mailbox sender", () => {
    const r = resolveMailTransport(ik, "auth");
    expect(r.ok && r.transport.kind).toBe("infomaniak-smtp");
    if (r.ok && r.transport.kind !== "legacy-brevo" && r.transport.kind !== "internal-relay") {
      expect(r.transport.host).toBe("mail.infomaniak.com");
      expect(r.transport.fromEmail).toBe("auth@rout.be");
    }
  });
  it("explicit MAIL_TRANSPORT wins over legacy MAIL_PROVIDER", () => {
    const r = resolveMailTransport({ ...direct, MAIL_PROVIDER: "brevo" }, "system");
    expect(r.ok && r.transport.kind).toBe("6a-direct");
  });
  it("explicit brevo/postmark/unknown transport fails closed, never reroutes", () => {
    for (const v of ["brevo", "postmark", "smtp", "6a", ""]) {
      if (!v) continue;
      const r = resolveMailTransport({ ...ik, MAIL_TRANSPORT: v }, "auth");
      expect(r.ok, v).toBe(false);
    }
  });
  it("6a-direct without host or pass refuses with no fallback", () => {
    expect(resolveMailTransport({ MAIL_TRANSPORT: "6a-direct", MAIL_6A_PASS_AUTH: "a" }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ MAIL_TRANSPORT: "6a-direct", MAIL_6A_SMTP_HOST: "mx1.rout.be" }, "auth").ok).toBe(false);
  });
  it("6a-direct rejects provider hosts and non-rout.be mailboxes", () => {
    for (const host of ["mail.infomaniak.com", "smtp.brevo.com", "mx.improvmx.com", "localhost", "mx1"]) {
      expect(resolveMailTransport({ ...direct, MAIL_6A_SMTP_HOST: host }, "auth").ok, host).toBe(false);
    }
    expect(resolveMailTransport({ ...direct, MAIL_6A_USER_AUTH: "auth@evil.example" }, "auth").ok).toBe(false);
  });
  it("only ports 465/587 are accepted on both transports", () => {
    expect(resolveMailTransport({ ...direct, MAIL_6A_SMTP_PORT: "25" }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ ...ik, SMTP_PORT: "2525" }, "auth").ok).toBe(false);
    const r = resolveMailTransport({ ...direct, MAIL_6A_SMTP_PORT: "465" }, "auth");
    expect(r.ok && r.transport.kind === "6a-direct" && r.transport.port).toBe(465);
  });
  it("legacy brevo stays available only when MAIL_TRANSPORT is unset", () => {
    const r = resolveMailTransport({ MAIL_PROVIDER: "brevo" }, "auth");
    expect(r.ok && r.transport.kind).toBe("legacy-brevo");
    expect(resolveMailTransport({ MAIL_PROVIDER: "postmark", ...ik }, "auth").ok).toBe(false);
  });
  it("unrecognised legacy MAIL_PROVIDER refuses, never silent SMTP fallback", () => {
    expect(resolveMailTransport({ ...ik, MAIL_PROVIDER: "x".repeat(980) }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ ...ik, MAIL_PROVIDER: "sendgrid" }, "auth").ok).toBe(false);
  });
  it("empty/whitespace MAIL_TRANSPORT counts as unset", () => {
    const r = resolveMailTransport({ MAIL_TRANSPORT: "  ", MAIL_PROVIDER: " brevo " }, "auth");
    expect(r.ok && r.transport.kind).toBe("legacy-brevo");
    const r2 = resolveMailTransport({ ...ik, MAIL_TRANSPORT: "", MAIL_PROVIDER: " " }, "auth");
    expect(r2.ok && r2.transport.kind).toBe("infomaniak-smtp");
  });
  it("internal-relay is admin-only and refuses leftover provider credentials", () => {
    const relay = {
      MAIL_TRANSPORT: "internal-relay", APP_MODE: "admin",
      ROUT_MAIL_RELAY_URL: "http://rout:3000/api/internal/mail-relay",
      ROUT_MAIL_RELAY_SECRET: "r".repeat(48),
    };
    const r = resolveMailTransport(relay, "auth");
    expect(r.ok && r.transport.kind).toBe("internal-relay");
    expect(resolveMailTransport({ ...relay, APP_MODE: "public" }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ ...relay, BREVO_API_KEY: "xkeysib-synthetic" }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ ...relay, SMTP_PASS_AUTH: "x" }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ ...relay, MAIL_PROVIDER: "brevo" }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ ...relay, ROUT_MAIL_RELAY_URL: "https://rout.be/api/internal/mail-relay" }, "auth").ok).toBe(false);
    expect(resolveMailTransport({ ...relay, ROUT_MAIL_RELAY_SECRET: "short" }, "auth").ok).toBe(false);
  });
  it("missing infomaniak pass refuses; transportConfigured reflects that", () => {
    expect(resolveMailTransport({}, "auth").ok).toBe(false);
    expect(transportConfigured({})).toBe(false);
    expect(transportConfigured(ik)).toBe(true);
    expect(transportConfigured({ MAIL_TRANSPORT: "brevo", ...ik })).toBe(false);
  });
});
