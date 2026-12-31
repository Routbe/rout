import { afterEach, describe, expect, it, vi } from "vitest";
import { appMode, hostAllowed, isCronPath, modeDecision, serverModeDecision, socialLoginAllowed } from "@/shared/lib/app-mode";
afterEach(() => { vi.unstubAllEnvs(); });

describe("app mode split", () => {
  it("public mode returns 404 for admin pages and admin API", () => {
    expect(modeDecision("public", "/admin")).toEqual({ kind: "notFound" });
    expect(modeDecision("public", "/admin/custom-badges")).toEqual({ kind: "notFound" });
    expect(modeDecision("public", "/api/admin/users")).toEqual({ kind: "notFound" });
    expect(modeDecision("public", "/@jona")).toEqual({ kind: "allow" });
  });

  it("admin mode redirects the root and public profiles to the admin sign-in", () => {
    expect(modeDecision("admin", "/").kind).toBe("redirect");
    expect(modeDecision("admin", "/@jona").kind).toBe("redirect");
    expect(modeDecision("admin", "/admin")).toEqual({ kind: "allow" });
    expect(modeDecision("admin", "/auth/sign-in")).toEqual({ kind: "allow" });
  });

  it("admin mode refuses social login", () => {
    expect(socialLoginAllowed("admin")).toBe(false);
    expect(socialLoginAllowed("public")).toBe(true);
  });
  it("admin sign-in can read provider status and clear the session", () => {
    expect(modeDecision("admin", "/api/public/auth/providers")).toEqual({ kind: "allow" });
    expect(modeDecision("admin", "/api/public/session/logout")).toEqual({ kind: "allow" });
  });
  it("admin rejects registration, public OAuth and extension bypasses", () => {
    for (const path of ["/auth/sign-up", "/auth/bluesky", "/api/public/oauth/token", "/api/public/users.json", "/authentication", "/api/public/cronology"]) expect(modeDecision("admin", path).kind).toBe("redirect");
  });
  it("admin hard-404s every cron endpoint, public keeps them", () => {
    for (const path of ["/api/public/cron/cleanup-assets", "/api/public/cron/purge-accounts", "/api_/public/cron/sync-socials"]) {
      expect(isCronPath(path)).toBe(true);
      expect(modeDecision("admin", path)).toEqual({ kind: "notFound" });
      expect(serverModeDecision("admin", "GET", path)).toEqual({ kind: "notFound" });
      expect(modeDecision("public", path)).toEqual({ kind: "allow" });
    }
    expect(isCronPath("/api/public/cronology")).toBe(false);
  });
  it("admin sign-in keeps its proof-of-work and report endpoints", () => {
    for (const path of ["/api/v1/pow/challenge", "/workers/rout-pow.js", "/api/public/reports", "/api/healthz"])
      expect(modeDecision("admin", path), path).toEqual({ kind: "allow" });
  });
  it("server edge redirects only GET/HEAD outside the portal", () => {
    expect(serverModeDecision("admin", "GET", "/").kind).toBe("redirect");
    expect(serverModeDecision("admin", "HEAD", "/@jona").kind).toBe("redirect");
    expect(serverModeDecision("admin", "POST", "/api/public/oauth/token")).toEqual({ kind: "notFound" });
    expect(serverModeDecision("public", "POST", "/api/admin/users")).toEqual({ kind: "notFound" });
  });
  it("admin build answers only on rout.dlp.li, exactly", () => {
    expect(hostAllowed("admin", "rout.dlp.li")).toBe(true);
    expect(hostAllowed("admin", "ROUT.DLP.LI:443")).toBe(true);
    for (const host of ["routdlpli.vercel.app", "admin-abc123-rout.vercel.app", "rout.be", "www.rout.be", "sub.rout.dlp.li", "rout.dlp.li.", "rout.dlp.li.evil.example", "localhost:3000"])
      expect(hostAllowed("admin", host), host).toBe(false);
  });
  it("public build never answers on the admin origin; dev mode is open", () => {
    expect(hostAllowed("public", "rout.be")).toBe(true);
    expect(hostAllowed("public", "jan.rout.be")).toBe(true);
    expect(hostAllowed("public", "rout.dlp.li")).toBe(false);
    expect(hostAllowed("all", "localhost:3000")).toBe(true);
    expect(hostAllowed("all", "rout.dlp.li")).toBe(true);
  });
  it("a pinned public build cannot be reopened by a server override", () => {
    vi.stubEnv("VITE_APP_MODE", "public"); vi.stubEnv("APP_MODE", "admin");
    expect(appMode()).toBe("public");
  });
});
