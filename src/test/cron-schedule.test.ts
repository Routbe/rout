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
import { generatedCronFiles } from "../../scripts/generate-cron-systemd";
import { devOriginsAllowed, selfhostEnabled } from "@/lib/runtime-env";
import { trustedClientIp } from "@/shared/platform/client-ip";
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

  it("single-sovereign bundle carries all 16 generated timers, byte-exact", () => {
    // The v9 bundle is the live shape: timers that only exist under
    // deploy/systemd never run there (cron-scheduler unproven on v9).
    // Every generated file must match the generator output exactly, so
    // a hand-edited timer or a schedule row without regeneration fails.
    const generated = generatedCronFiles();
    expect(CRON_JOBS).toHaveLength(16);
    for (const [rel, content] of generated) {
      const path = join(ROOT, rel);
      expect(existsSync(path), rel).toBe(true);
      expect(readFileSync(path, "utf8"), rel).toBe(content);
    }
    const bundleTimers = readdirSync(join(ROOT, "infra/single-sovereign/systemd"))
      .filter((f) => f.startsWith("rout-cron-") && f.endsWith(".timer") && f !== "rout-cron-heartbeat.timer")
      .sort();
    expect(bundleTimers).toEqual(CRON_JOBS.map((j) => `rout-cron-${j.name}.timer`).sort());
    for (const job of CRON_JOBS) {
      expect(job.cadenceSec, job.name).toBeGreaterThan(0);
      // A job that can run longer than its cadence piles up against the
      // overlap lock and silently skips runs; heartbeat math assumes
      // timeout < cadence.
      expect(job.timeoutSec, job.name).toBeLessThan(job.cadenceSec);
    }
  });

  it("bundle cron service is least-privilege and alarms on failure", () => {
    const service = readFileSync(
      join(ROOT, "infra/single-sovereign/systemd/rout-cron@.service"),
      "utf8",
    );
    // Only the two-key cron env, never the full app runtime env.
    expect(service).toContain("EnvironmentFile=/run/rout-cron/runtime.env");
    expect(service).not.toContain("/run/rout-app/runtime.env");
    expect(service).not.toMatch(/DATABASE_URL|ROUT_VAULT_KEK|BETTER_AUTH_SECRET/);
    // Failure must alarm through the existing alert unit, and a standby
    // node must skip (ExecCondition) instead of failing every cadence.
    expect(service).toContain("OnFailure=rout-alert@%n.service");
    expect(service).toContain("ExecCondition=/usr/bin/test ! -e /etc/rout/cron-standby");
    // Loopback only: the runner may not reach anything but the app.
    expect(service).toContain("IPAddressDeny=any");
    expect(service).toContain("IPAddressAllow=localhost");
    expect(service).toContain("User=10004");
    expect(service).not.toContain("docker");
    const heartbeat = readFileSync(
      join(ROOT, "infra/single-sovereign/systemd/rout-cron-heartbeat.service"),
      "utf8",
    );
    expect(heartbeat).toContain("OnFailure=rout-alert@%n.service");
    expect(heartbeat).toContain("ExecCondition=/usr/bin/test ! -e /etc/rout/cron-standby");
    const heartbeatTimer = readFileSync(
      join(ROOT, "infra/single-sovereign/systemd/rout-cron-heartbeat.timer"),
      "utf8",
    );
    expect(heartbeatTimer).toContain("OnUnitActiveSec=1min");
    expect(heartbeatTimer).toContain("Unit=rout-cron-heartbeat.service");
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
    expect(devOriginsAllowed({})).toBe(false);
    expect(devOriginsAllowed({ NODE_ENV: "development" })).toBe(true);
    expect(selfhostEnabled({ SELFHOST_ENABLED: "true" })).toBe(true);
  });

  it("client IP ignores vendor forwarding headers in every mode", () => {
    const headers = { get: (n: string) => (n === "x-vercel-forwarded-for" ? "203.0.113.9" : null) };
    expect(trustedClientIp(headers, { SELFHOST_ENABLED: "true" })).toBeNull();
    expect(trustedClientIp(headers, {})).toBeNull();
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
