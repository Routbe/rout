import { describe, expect, it } from "vitest";
import { cronGuard } from "./cron-auth";

const env = { CRON_SECRET: "vercel-secret-0123456789", LOVABLE_CRON_SECRET: "other-secret-0123456789" };
const req = (headers: Record<string, string>, url = "https://rout.be/api/public/cron/cleanup-assets") => new Request(url, { headers });

describe("cleanup job password", () => {
  it("accepts CRON_SECRET from either header", async () => {
    expect(await cronGuard(req({ authorization: "Bearer vercel-secret-0123456789" }), env)).toBeNull();
    expect(await cronGuard(req({ "x-cron-secret": "vercel-secret-0123456789" }), env)).toBeNull();
  });
  it("no longer accepts LOVABLE_CRON_SECRET", async () => {
    expect((await cronGuard(req({ "x-cron-secret": "other-secret-0123456789" }), env))?.status).toBe(401);
    expect((await cronGuard(req({ "x-cron-secret": "other-secret-0123456789" }), { LOVABLE_CRON_SECRET: "other-secret-0123456789" }))?.status).toBe(503);
  });
  it("refuses a secret in the URL, a wrong or a missing one", async () => {
    expect((await cronGuard(req({}, "https://rout.be/api/public/cron/cleanup-assets?token=vercel-secret-0123456789"), env))?.status).toBe(401);
    expect((await cronGuard(req({ authorization: "Bearer nope" }), env))?.status).toBe(401);
    expect((await cronGuard(req({}), env))?.status).toBe(401);
  });
  it("standby node refuses cron with 404 even with the correct secret", async () => {
    const standby = { ...env, ROUT_STANDBY: "true" };
    expect((await cronGuard(req({ authorization: "Bearer vercel-secret-0123456789" }), standby))?.status).toBe(404);
    expect((await cronGuard(req({}), standby))?.status).toBe(404);
    // Promotion (flag off) restores the normal secret check.
    expect(await cronGuard(req({ authorization: "Bearer vercel-secret-0123456789" }), { ...env, ROUT_STANDBY: "false" })).toBeNull();
  });
  it("is closed when no secret is configured", async () => {
    expect((await cronGuard(req({ authorization: "Bearer x" }), {}))?.status).toBe(503);
  });
});

describe("every scheduled job checks its password the same way", () => {
  it("each /api/public/cron route calls cronGuard and never compares the secret itself", async () => {
    const { readdirSync, readFileSync } = await import("node:fs");
    const files = readdirSync("src/routes").filter((f) => f.startsWith("api_.public.cron."));
    expect(files.length).toBeGreaterThan(10);
    for (const f of files) {
      const src = readFileSync(`src/routes/${f}`, "utf8");
      expect(src, f).toContain("cronGuard(request)");
      expect(src, f).not.toMatch(/process\.env\[["'](LOVABLE_)?CRON_SECRET["']\]/);
    }
  });
});
