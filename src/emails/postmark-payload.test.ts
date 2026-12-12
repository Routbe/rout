import { describe, expect, it } from "vitest";
import { buildPostmarkPayload, AUTH_SENDER, SYSTEM_SENDER } from "./send.server";

const base = { to: "a@example.com", subject: "Code", html: '<a href="https://rout.be/auth/verify?t=1">x</a>', text: "x", correlationId: "mail_1", from: { name: "ROUT System", email: "system@send.rout.be" } };

describe("Postmark payload", () => {
  it("never tracks opens or links and uses the transactional stream", () => {
    const p = buildPostmarkPayload(base);
    expect(p["TrackOpens"]).toBe(false);
    expect(p["TrackLinks"]).toBe("None");
    expect(p["MessageStream"]).toBe("outbound");
    expect(p["HtmlBody"]).toContain('href="https://rout.be/auth/verify?t=1"');
  });
  it("never carries List-Unsubscribe or other list headers, even when asked", () => {
    const p = buildPostmarkPayload({ ...base, extraHeaders: { "List-Unsubscribe": "<mailto:x>", "List-Unsubscribe-Post": "One-Click", Precedence: "bulk" } });
    const names = (p["Headers"] as { Name: string }[]).map((h) => h.Name.toLowerCase());
    expect(names).toEqual(["x-entity-ref-id"]);
  });
  it("adds a per-message X-Entity-Ref-ID", () => {
    const p = buildPostmarkPayload(base);
    expect(p["Headers"]).toContainEqual({ Name: "X-Entity-Ref-ID", Value: "mail_1" });
  });
  it("blocks @rout.be senders fail-closed: no proven Postmark alignment under DMARC p=reject", () => {
    const { from: _from, ...noFrom } = base;
    expect(() => buildPostmarkPayload({ ...noFrom, category: "login" })).toThrow(/DMARC.*auth@rout\.be/);
    expect(() => buildPostmarkPayload({ ...noFrom, category: "payment" })).toThrow(/DMARC.*system@rout\.be/);
    expect(AUTH_SENDER).toContain("auth@rout.be");
    expect(SYSTEM_SENDER).toContain("system@rout.be");
  });
  it("allows an explicit @send.rout.be sender, keeping display name and Reply-To hallo@rout.be", () => {
    const p = buildPostmarkPayload({ ...base, category: "login", from: { name: "ROUT Authentication", email: "auth@send.rout.be" } });
    expect(p["From"]).toBe('"ROUT Authentication" <auth@send.rout.be>');
    expect(p["ReplyTo"]).toContain("hallo@rout.be");
  });
});
