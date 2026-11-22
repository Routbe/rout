// @vitest-environment node
/**
 * Organisation review documents must be purged at the latest 7 days after upload
 * (db/0300). Vercel Hobby runs one daily job, so that job has to run the trust sweep,
 * and only for the right scheduler secret.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

const sweep = vi.fn(async () => ({ domains: { checked: 0 }, maintenance: { purged: 1 } }));
const ok = vi.fn(async () => ({ ok: true }));
vi.mock("@/lib/org-attestation/attestation.server", () => ({ attestationSweep: sweep }));
vi.mock("@/lib/assets.server", () => ({ purgeExpiredAssets: ok }));
vi.mock("@/lib/storage/shared-files.server", () => ({ purgeExpiredSharedFiles: ok }));
vi.mock("@/lib/altcha.server", () => ({ purgeExpiredAltcha: ok }));
vi.mock("@/lib/security-code.server", () => ({ purgeExpiredSecurityCodes: ok }));
vi.mock("@/lib/subdomain-claims.server", () => ({ runDnsPropagationCheck: ok }));
vi.mock("@/lib/questions.server", () => ({ qaMaintenance: ok }));
vi.mock("@/lib/indexnow/indexnow.server", () => ({ pingRecentLandingPages: ok }));

const SECRET = "cron-secret-0123456789abcdef";

async function callDaily(headers: Record<string, string>) {
  const { Route } = await import("@/routes/api_.public.cron.cleanup-assets");
  const handlers = (Route.options as unknown as { server: { handlers: Record<string, (c: { request: Request }) => Promise<Response>> } }).server.handlers;
  return handlers["GET"]!({ request: new Request("https://rout.be/api/public/cron/cleanup-assets", { headers }) });
}

describe("the single daily job purges organisation review documents", () => {
  beforeEach(() => {
    sweep.mockClear();
    vi.stubEnv("CRON_SECRET", SECRET);
  });

  it("runs the trust sweep once per run and reports its result", async () => {
    const res = await callDaily({ authorization: `Bearer ${SECRET}` });
    expect(res.status).toBe(200);
    expect(sweep).toHaveBeenCalledTimes(1);
    expect((await res.json()).organisationTrust).toEqual({ domains: { checked: 0 }, maintenance: { purged: 1 } });
  });

  it("never runs the trust sweep for a wrong secret", async () => {
    expect((await callDaily({ authorization: "Bearer wrong" })).status).toBe(401);
    expect(sweep).not.toHaveBeenCalled();
  });

  it("a failing trust sweep does not stop the other purges", async () => {
    sweep.mockRejectedValueOnce(new Error("neon down"));
    const body = await (await callDaily({ authorization: `Bearer ${SECRET}` })).json();
    expect(body.organisationTrust).toEqual({ ok: false, code: "organisation_trust_failed" });
    expect(body.assets).toEqual({ ok: true });
  });

  it("a failing trust sweep makes the whole run answer 500", async () => {
    sweep.mockRejectedValueOnce(new Error("neon down"));
    const res = await callDaily({ authorization: `Bearer ${SECRET}` });
    expect(res.status).toBe(500);
    const body = await res.json();
    expect(body.ok).toBe(false);
    expect(body.failed).toEqual(["organisation_trust_failed"]);
  });

  it("the failure answer and log never carry the error text", async () => {
    const pii = "jane.doe@example.com failed for 10.1.2.3";
    sweep.mockRejectedValueOnce(new Error(pii));
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const res = await callDaily({ authorization: `Bearer ${SECRET}` });
    const text = await res.text();
    const logged = JSON.stringify(spy.mock.calls);
    spy.mockRestore();
    expect(text).not.toContain("jane.doe");
    expect(logged).not.toContain("jane.doe");
    expect(logged).not.toContain("10.1.2.3");
  });

  it("a fully successful run answers 200 with ok true", async () => {
    const res = await callDaily({ authorization: `Bearer ${SECRET}` });
    expect(res.status).toBe(200);
    expect((await res.json()).ok).toBe(true);
  });
});
