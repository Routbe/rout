import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  DEGRADATION_ERROR_CODES,
  degradationBody,
  degradationDecision,
  degradationJsonResponse,
  maintenancePageHtml,
  maintenancePageResponse,
  parseDegradationState,
  retryAfterSeconds,
  type DegradationSnapshot,
} from "./auth-degradation";
import { currentDegradation, resetDegradationCacheForTest } from "./auth-degradation.server";
import { beginDraining, resetDrainingForTest } from "./draining";

const NOW = Date.parse("2026-12-20T00:00:00Z");
const snap = (state: DegradationSnapshot["state"], deadline: string | null = null) => ({
  state,
  drainDeadline: deadline,
  reason: "test",
});

describe("ADR-13 degradation contract", () => {
  it("body has exactly the contract keys and a closed error_code", () => {
    for (const state of ["DRAINING", "DEGRADED_READONLY", "MAINTENANCE"] as const) {
      const body = degradationBody(snap(state, "2026-12-20T00:02:00Z"), NOW);
      expect(Object.keys(body).sort()).toEqual(
        ["drain_deadline", "error_code", "retry_after_seconds", "retryable", "state"].sort(),
      );
      expect(DEGRADATION_ERROR_CODES).toContain(body.error_code);
      expect(body.retry_after_seconds).toBe(120);
      expect(body.retryable).toBe(true);
    }
  });

  it("retry-after is deadline-derived, bounded, never a fake instant", () => {
    expect(retryAfterSeconds(snap("DRAINING"), NOW)).toBe(30);
    expect(retryAfterSeconds(snap("DRAINING", "2026-12-19T23:00:00Z"), NOW)).toBe(30);
    expect(retryAfterSeconds(snap("DRAINING", "2027-01-01T00:00:00Z"), NOW)).toBe(3600);
  });

  it("malformed state file fails closed to MAINTENANCE, never ONLINE", () => {
    expect(parseDegradationState("not json").state).toBe("MAINTENANCE");
    expect(parseDegradationState('{"state":"WHATEVER"}').state).toBe("MAINTENANCE");
    expect(parseDegradationState('{"state":"DRAINING","drain_deadline":"junk"}')).toEqual({
      state: "DRAINING",
      drainDeadline: null,
      reason: null,
    });
  });

  it("unconfigured = ONLINE pass-through; configured-but-missing = MAINTENANCE", () => {
    resetDegradationCacheForTest();
    resetDrainingForTest();
    expect(currentDegradation({}).state).toBe("ONLINE");
    expect(
      currentDegradation({ ROUT_DEGRADATION_STATE_FILE: "/nonexistent/rout-state.json" }).state,
    ).toBe("MAINTENANCE");
  });

  it("SIGTERM drain refuses mutations even when the state file says ONLINE", () => {
    resetDrainingForTest();
    beginDraining();
    expect(currentDegradation({}).state).toBe("DRAINING");
    resetDrainingForTest();
  });

  it("DRAINING refuses OTP/auth mutations, serves reads and pages", () => {
    const d = snap("DRAINING");
    // The OTP-send mutation is refused before any handler/mailer runs.
    expect(degradationDecision(d, "POST", "/api/auth/email-otp/send-verification-otp").kind).toBe(
      "json",
    );
    expect(degradationDecision(d, "POST", "/api/auth/sign-in/email-otp").kind).toBe("json");
    expect(degradationDecision(d, "GET", "/api/auth/get-session").kind).toBe("pass");
    expect(degradationDecision(d, "GET", "/auth/sign-in").kind).toBe("pass");
    expect(degradationDecision(d, "GET", "/api/healthz").kind).toBe("pass");
    expect(degradationDecision(d, "GET", "/api/readyz").kind).toBe("pass");
  });

  it("DEGRADED_READONLY refuses writes, MAINTENANCE splits API JSON vs page 503", () => {
    expect(degradationDecision(snap("DEGRADED_READONLY"), "POST", "/api/x").kind).toBe("json");
    expect(degradationDecision(snap("DEGRADED_READONLY"), "GET", "/api/x").kind).toBe("pass");
    expect(degradationDecision(snap("MAINTENANCE"), "GET", "/api/auth/get-session").kind).toBe(
      "json",
    );
    expect(degradationDecision(snap("MAINTENANCE"), "GET", "/").kind).toBe("maintenance-page");
    expect(degradationDecision(snap("ONLINE"), "POST", "/api/auth/x").kind).toBe("pass");
  });

  it("JSON response is 503 no-store with Retry-After, never HTML", async () => {
    const res = degradationJsonResponse(snap("DRAINING", "2026-12-20T00:01:00Z"), NOW);
    expect(res.status).toBe(503);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("retry-after")).toBe("60");
    const body = (await res.json()) as Record<string, unknown>;
    expect(body["error_code"]).toBe("auth_draining");
  });

  it("maintenance page is standalone: no external calls, no login form", async () => {
    const html = maintenancePageHtml(30);
    expect(html).toContain("data-rout-maintenance");
    expect(html).not.toMatch(/https?:\/\//);
    expect(html).not.toMatch(/<script|<form|<input|<link|<img/);
    const res = maintenancePageResponse(snap("MAINTENANCE"), NOW);
    expect(res.status).toBe(503);
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(await res.text()).toContain("data-rout-maintenance");
  });

  it("edge producer carries the identical contract (Caddyfile parity)", () => {
    for (const path of [
      "infra/single-sovereign/Caddyfile",
      "infra/single-sovereign/Caddyfile.internal",
    ]) {
      const caddy = readFileSync(path, "utf8");
      expect(caddy).toContain("handle_errors");
      for (const key of [
        "state",
        "error_code",
        "drain_deadline",
        "retry_after_seconds",
        "retryable",
      ]) {
        expect(caddy).toContain(`"${key}"`);
      }
      expect(caddy).toContain('"upstream_unavailable"');
      expect(caddy).toContain("data-rout-maintenance");
      expect(caddy).toContain("default-src 'none'");
      // Edge page must stay standalone too.
      const pageLine = caddy.split("\n").find((l) => l.includes("data-rout-maintenance")) ?? "";
      expect(pageLine).not.toMatch(/https?:\/\//);
      expect(pageLine).not.toMatch(/<script|<form|<input/);
    }
  });
});
