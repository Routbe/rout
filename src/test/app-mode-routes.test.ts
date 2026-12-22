// @vitest-environment node
import { readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { isAdminShellSpecifier, routeIgnorePattern } from "@/lib/app-mode-routes";

const ignored = (mode: "public" | "admin", name: string) => new RegExp(routeIgnorePattern(mode) ?? "(?!)").test(name);

describe("build-time route split", () => {
  it("public build drops admin routes only", () => {
    for (const n of ["admin.tsx", "admin.members.tsx", "admin.index.tsx", "api_.admin.users.ts", "dev.emails.tsx"]) expect(ignored("public", n)).toBe(true);
    for (const n of ["__root.tsx", "index.tsx", "$username.tsx", "_authenticated", "dashboard.tsx", "auth.tsx"]) expect(ignored("public", n)).toBe(false);
  });
  it("admin build keeps only the portal and sign-in", () => {
    for (const n of ["__root.tsx", "_authenticated.tsx", "_authenticated", "admin.tsx", "admin.sepa.tsx", "auth.$authView.tsx", "auth_.continue.ts", "api_.auth.$.ts", "api_.v1.pow.challenge.ts", "workers.rout-pow[.]js.ts", "api_.public.reports.ts", "api_.healthz.ts"]) expect(ignored("admin", n)).toBe(false);
    for (const n of ["index.tsx", "$username.tsx", "dashboard.tsx", "console.tsx", "studio.tsx", "api_.public.stripe-webhook.ts", "api_.public.cron.cleanup-assets.ts", "api_.public.cron.purge-altcha.ts", "login.tsx", "api_.readyz.ts"]) expect(ignored("admin", n)).toBe(true);
  });
  it("unset mode keeps everything", () => expect(routeIgnorePattern("all")).toBeUndefined());
  it("admin retains the auth parent and necessary session endpoints", () => {
    for (const name of ["auth.tsx", "auth.index.tsx", "api_.public.auth.providers.ts", "api_.public.session.logout.ts", "api_.public.health.ts"]) expect(ignored("admin", name)).toBe(false);
  });
  it("admin excludes public identity-provider flows", () => {
    for (const name of ["auth.bluesky.tsx", "api_.public.oauth.token.ts", "api_.public.bluesky.start.ts", "api_.public.mastodon.start.ts"]) expect(ignored("admin", name)).toBe(true);
  });
});

describe("build-time route split against the real route tree", () => {
  const names = readdirSync("src/routes", { recursive: true })
    .map(String)
    .map((n) => n.split("/").pop() ?? n)
    .filter((n) => /\.(ts|tsx)$/.test(n));
  it("sanity: the real tree contains admin and cron routes", () => {
    expect(names.some((n) => n.startsWith("admin."))).toBe(true);
    expect(names.some((n) => n.startsWith("api_.public.cron."))).toBe(true);
  });
  it("public build contains zero admin route files", () => {
    const kept = names.filter((n) => !ignored("public", n));
    expect(kept.filter((n) => /^(admin(\.|$)|api_?\.admin(\.|$))/.test(n))).toEqual([]);
  });
  it("admin build contains zero cron route files and no public pages", () => {
    const kept = names.filter((n) => !ignored("admin", n));
    expect(kept.filter((n) => n.includes(".cron."))).toEqual([]);
    for (const n of ["index.tsx", "$username.tsx", "tour.tsx", "login.tsx"]) expect(kept).not.toContain(n);
    for (const n of ["admin.index.tsx", "auth.$authView.tsx", "api_.auth.$.ts"]) expect(kept).toContain(n);
  });
});

describe("admin shell build-time exclusion", () => {
  it("matches only the admin shell specifier", () => {
    expect(isAdminShellSpecifier("@/components/shells/AdminAppShell")).toBe(true);
    expect(isAdminShellSpecifier("./components/shells/AdminAppShell.tsx")).toBe(true);
    expect(isAdminShellSpecifier("@/components/shells/PublicAppShell")).toBe(false);
    expect(isAdminShellSpecifier("@/components/admin/AdminFrame")).toBe(false);
  });
});
