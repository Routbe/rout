// @vitest-environment node
/**
 * Zero-Vercel P1b: every cron route has a reviewed schedule row and a
 * systemd timer, and the runner enforces lock/timeout/exit-code rules.
 * Drift (new route without schedule) fails here instead of silently
 * never running in production.
 */
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { CRON_JOBS } from "../../scripts/cron-schedule";
import { runCronJob } from "../../scripts/cron-runner";
import { devOriginsAllowed, selfhostEnabled } from "@/lib/runtime-env";
import { trustedClientIp } from "@/lib/client-ip";
import { beginDraining, installGracefulShutdown, isDraining, resetDrainingForTest } from "@/lib/draining";

const ROOT = join(import.meta.dirname, "..", "..");

describe("cron schedule completeness", () => {
  it("covers exactly the cron route files, each with a systemd timer", () => {
    const routes = readdirSync(join(ROOT, "src/routes"))
      .filter((f) => f.startsWith("api_.public.cron.") && f.endsWith(".ts"))
      .map((f) => f.replace("api_.public.cron.", "").replace(/\.ts$/, ""))
      .sort();
    expect(CRON_JOBS.map((j) => j.name).sort()).toEqual(routes);
    for (const job of CRON_JOBS) {
      const timer = join(ROOT, "deploy/systemd", `rout-cron-${job.name}.timer`);
      expect(existsSync(timer), timer).toBe(true);
      const text = readFileSync(timer, "utf8");
      expect(text).toContain(`OnCalendar=${job.onCalendar} UTC`);
      expect(text).toContain(`Unit=rout-cron@${job.name}.service`);
      expect(job.timeoutSec).toBeGreaterThan(0);
    }
    expect(existsSync(join(ROOT, "deploy/systemd/rout-cron@.service"))).toBe(true);
  });
});

describe("cron runner", () => {
  const lockRoot = mkdtempSync(join(tmpdir(), "rout-cron-test-"));
  afterAll(() => rmSync(lockRoot, { recursive: true, force: true }));
  const env = { CRON_SECRET: "x".repeat(40), CRON_LOCK_DIR: lockRoot };

  it("calls the internal route with the bearer secret and returns 0", async () => {
    const send = vi.fn(async () => Response.json({ ok: true }));
    expect(await runCronJob("deliver-webhooks", env, send as never)).toBe(0);
    const [url, init] = send.mock.calls[0] as unknown as [URL, RequestInit];
    expect(url.toString()).toBe("http://app:3000/api/public/cron/deliver-webhooks");
    expect((init.headers as Record<string, string>).authorization).toBe(`Bearer ${env.CRON_SECRET}`);
  });

  it("fails closed: unknown job, short secret, ok=false, non-200", async () => {
    const ok = vi.fn(async () => Response.json({ ok: true }));
    expect(await runCronJob("nope", env, ok as never)).toBe(3);
    expect(await runCronJob("deliver-webhooks", { ...env, CRON_SECRET: "short" }, ok as never)).toBe(1);
    const bad = vi.fn(async () => Response.json({ ok: false }));
    expect(await runCronJob("deliver-webhooks", env, bad as never)).toBe(1);
    const err = vi.fn(async () => new Response("no", { status: 500 }));
    expect(await runCronJob("deliver-webhooks", env, err as never)).toBe(1);
  });

  it("overlap lock refuses a concurrent run with exit 2", async () => {
    let release!: () => void;
    const slow = vi.fn(() => new Promise<Response>((r) => { release = () => r(Response.json({ ok: true })); }));
    const first = runCronJob("scan-transfers", env, slow as never);
    expect(await runCronJob("scan-transfers", env, slow as never)).toBe(2);
    release();
    expect(await first).toBe(0);
  });
});

describe("zero-Vercel runtime classification", () => {
  it("dev origins never allowed on self-host or production", () => {
    expect(devOriginsAllowed({ SELFHOST_ENABLED: "true", NODE_ENV: "development" })).toBe(false);
    expect(devOriginsAllowed({ NODE_ENV: "production" })).toBe(false);
    expect(devOriginsAllowed({ VERCEL_ENV: "production", NODE_ENV: "development" })).toBe(false);
    expect(devOriginsAllowed({})).toBe(false);
    expect(devOriginsAllowed({ NODE_ENV: "development" })).toBe(true);
    expect(selfhostEnabled({ SELFHOST_ENABLED: "true" })).toBe(true);
  });

  it("self-host client IP ignores x-vercel-forwarded-for", () => {
    const headers = { get: (n: string) => (n === "x-vercel-forwarded-for" ? "203.0.113.9" : null) };
    expect(trustedClientIp(headers, { SELFHOST_ENABLED: "true" })).toBeNull();
    expect(trustedClientIp(headers, {})).toBe("203.0.113.9");
    const both = { get: (n: string) => (n === "x-real-ip" ? "198.51.100.7" : "203.0.113.9") };
    expect(trustedClientIp(both, { SELFHOST_ENABLED: "true" })).toBe("198.51.100.7");
  });

  it("graceful shutdown installs only on self-host and flips draining", () => {
    resetDrainingForTest();
    expect(installGracefulShutdown({}, { exit: () => {} })).toBe(false);
    expect(isDraining()).toBe(false);
    beginDraining();
    expect(isDraining()).toBe(true);
    resetDrainingForTest();
  });
});
