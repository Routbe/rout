import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

// Stateful in-memory stand-in for the rows these flows touch. The ownership
// select honours a `status = 'active'` filter exactly like Postgres would, so
// the G1 double-save test fails if that filter ever disappears again.
const db = vi.hoisted(() => ({
  tokenConsumed: false,
  aliases: [] as { user_id: string; handle: string; domain: string; forward_to: string; status: string; sync_error: string | null }[],
}));

vi.mock("@/shared/platform/neon", () => ({
  sql: Object.assign(
    async (strings: TemplateStringsArray, ...values: unknown[]) => {
      const q = strings.join("?");
      if (q.includes("from public.profiles")) {
        return [{ username: "jan", verified: true, is_early_believer: false, is_paid: false, forwarding_email_verified: true }];
      }
      if (q.includes("insert into public.email_aliases")) {
        const [user_id, handle, domain, forward_to, status, sync_error] = values as string[];
        const row = { user_id, handle, domain, forward_to, status, sync_error };
        const i = db.aliases.findIndex((r) => r.user_id === user_id && r.domain === domain);
        if (i >= 0) db.aliases[i] = row;
        else db.aliases.push(row);
        return [];
      }
      if (q.includes("select 1 from public.email_aliases")) {
        const [userId, handle, domain] = values as string[];
        const activeOnly = q.includes("status = 'active'");
        return db.aliases.filter(
          (r) =>
            r.user_id === userId &&
            r.handle === handle &&
            r.domain === domain &&
            (!activeOnly || r.status === "active"),
        );
      }
      if (q.includes("from public.email_aliases")) {
        return db.aliases.filter((r) => r.user_id === values[0]);
      }
      return [];
    },
    { unsafe: (s: string) => s },
  ),
}));

vi.mock("@/lib/profile-private.server", () => ({
  readMyPrivateProfile: async () => ({ forwarding_email: "attacker@example.com" }),
  findForwardingToken: async () => ({
    id: "user-1",
    forwarding_email: "jan@example.com",
    forwarding_email_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
  }),
  // Atomic single-use consume, as in profile-private.server.ts: only the
  // first caller wins, a replay matches no row.
  consumeForwardingToken: async () => {
    if (db.tokenConsumed) return false;
    db.tokenConsumed = true;
    return true;
  },
}));

import { isReservedSlug, MAIL_SYSTEM_SLUGS } from "@/shared/lib/reserved-slugs";
import { FRAME_ANCESTORS, securityHeaders } from "./security-headers";
import { isApprovedHost } from "./app-url";
import { confirmForwardGet, confirmForwardPost } from "./forwarding-confirm-route.server";
import { confirmForwardingToken, hashForwardingToken } from "./forwarding.server";
import { aliasHealth, createAlias, deleteAlias, pauseAlias } from "./alias.server";
import { saveAliasDomains } from "./email-aliases.server";

const TOKEN = "a".repeat(40);

afterEach(() => {
  vi.unstubAllGlobals();
  // Allowlisted in scripts/check-no-improvmx.ts: legacy names appear here
  // only as negative cases proving they can never select a provider.
  delete process.env["IMPROVMX_API_KEY"];
  delete process.env["MAIL_ALIAS_PROVIDER"];
  delete process.env["MAIL_6A_ALIAS_ENDPOINT"];
  delete process.env["MAIL_6A_ALIAS_TOKEN"];
  db.aliases.length = 0;
  db.tokenConsumed = false;
});

describe("H3 reserved system mail names", () => {
  it("reserves every system mailbox name", () => {
    for (const name of [
      "hallo", "hello", "info", "noreply", "no-reply", "webmaster", "hostmaster",
      "mailer-daemon", "dmca", "postmaster", "abuse", "security", "support",
      "admin", "root", "system", "billing", "legal", "privacy", "rout", "api",
      "www", "mail", "smtp", "imap", "pop", "ftp", "dns", "ssl", "test",
    ]) {
      expect(isReservedSlug(name), name).toBe(true);
      expect(isReservedSlug(`@${name.toUpperCase()}`), name).toBe(true);
    }
    expect(MAIL_SYSTEM_SLUGS.length).toBeGreaterThan(30);
  });

  it("migration 0305 seeds the reserved names into handle_registry", () => {
    const sql = readFileSync("db/0305_reserve_system_mail_handles.sql", "utf8");
    for (const name of ["hallo", "info", "noreply", "mailer-daemon", "dmca"]) {
      expect(sql).toContain(`'${name}'`);
    }
    expect(sql).toContain("system_reserved");
    expect(sql).toContain("on conflict do nothing");
  });

  it("reserves the mail reporting names and migration 0310 seeds them", () => {
    // Full mail-system set: the five names added here plus the seven that
    // db/0305 already seeded (auth/system/bounce/bounces/smtp/mx/mail).
    for (const name of [
      "dmarc", "tlsrpt", "tls-rpt", "mta-sts", "bimi",
      "auth", "system", "bounce", "bounces", "smtp", "mx", "mail",
    ]) {
      expect(isReservedSlug(name), name).toBe(true);
      expect(isReservedSlug(`@${name.toUpperCase()}`), name).toBe(true);
    }
    const sql = readFileSync("db/0310_reserve_mail_reporting_handles.sql", "utf8");
    for (const name of ["dmarc", "tlsrpt", "tls-rpt", "mta-sts", "bimi"]) {
      expect(sql).toContain(`'${name}'`);
    }
    expect(sql).toContain("system_reserved");
    expect(sql).toContain("on conflict do nothing");
    const sql0305 = readFileSync("db/0305_reserve_system_mail_handles.sql", "utf8");
    for (const name of ["auth", "system", "bounce", "bounces", "smtp", "mx", "mail"]) {
      expect(sql0305).toContain(`'${name}'`);
    }
  });
});

describe("H4 no wildcard trust for user subdomains", () => {
  it("frame-ancestors lists exact hosts only", () => {
    expect(FRAME_ANCESTORS).not.toContain("*");
    expect(FRAME_ANCESTORS).toBe("frame-ancestors 'self'");
    for (const path of ["/", "/auth", "/settings"]) {
      expect(securityHeaders(true, path)["Content-Security-Policy"]).not.toContain("*.rout.be");
    }
  });

  it("approved hosts match exactly, never by suffix", () => {
    expect(isApprovedHost("rout.be")).toBe(true);
    expect(isApprovedHost("www.rout.be")).toBe(true);
    expect(isApprovedHost("rout.dlp.li")).toBe(true);
    expect(isApprovedHost("jan.rout.be")).toBe(false);
    expect(isApprovedHost("jan.u.rout.be")).toBe(false);
    expect(isApprovedHost("evilrout.be")).toBe(false);
  });

  it("trustedOrigins contains no http or wildcard entries", () => {
    const src = readFileSync("src/lib/better-auth.server.ts", "utf8");
    const block = src.slice(src.indexOf("trustedOrigins:"), src.indexOf("advanced:"));
    expect(block).not.toContain("*.");
    expect(block).not.toContain("http://${");
    expect(block).not.toContain("localhost:*");
  });
});

describe("H1 confirmation link never returns to the requester", () => {
  it("no layer returns confirmUrl or deliveryError", () => {
    for (const file of [
      "src/lib/forwarding.server.ts",
      "src/lib/forwarding.functions.ts",
      "src/components/dashboard/EmailForwardingPanel.tsx",
    ]) {
      const src = readFileSync(file, "utf8");
      expect(src, file).not.toMatch(/confirmUrl\s*[:,}]/);
      expect(src, file).not.toContain("deliveryError");
      expect(src, file).not.toContain("Copy confirmation link");
    }
  });

  it("tokens are stored only as SHA-256 hashes", async () => {
    const hash = await hashForwardingToken(TOKEN);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toContain(TOKEN);
    expect(await hashForwardingToken(TOKEN)).toBe(hash);
    const src = readFileSync("src/lib/forwarding.server.ts", "utf8");
    expect(src).toContain("forwarding_email_token = ${await hashForwardingToken(value)}");
  });
});

describe("H2 confirmation route", () => {
  it("GET renders a POST form and mutates nothing", async () => {
    const res = confirmForwardGet(
      new Request(`https://rout.be/api/public/email/confirm-forward?token=${TOKEN}`),
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('method="post"');
    expect(html).toContain(TOKEN);
    expect(res.headers.get("cache-control")).toBe("no-store");
  });

  it("POST confirms once; replay fails", async () => {
    let consumed = false;
    const confirm = async (value: string) => {
      if (value !== TOKEN || consumed) return { ok: false, reason: "invalid" };
      consumed = true;
      return { ok: true };
    };
    const post = () =>
      confirmForwardPost(
        new Request("https://rout.be/api/public/email/confirm-forward", {
          method: "POST",
          body: new URLSearchParams({ token: TOKEN }),
        }),
        confirm,
      );
    expect((await post()).status).toBe(200);
    expect((await post()).status).toBe(400);
  });

  it("confirmForwardingToken consumes atomically; replay fails", async () => {
    expect(await confirmForwardingToken(TOKEN)).toEqual({ ok: true, email: "jan@example.com" });
    expect(await confirmForwardingToken(TOKEN)).toEqual({ ok: false, reason: "invalid" });
  });

  it("POST with a short token never reaches confirmation", async () => {
    const confirm = vi.fn(async () => ({ ok: true }));
    const res = await confirmForwardPost(
      new Request("https://rout.be/api/public/email/confirm-forward", {
        method: "POST",
        body: new URLSearchParams({ token: "short" }),
      }),
      confirm,
    );
    expect(res.status).toBe(400);
    expect(confirm).not.toHaveBeenCalled();
  });
});

describe("H3 alias provisioning is fail-closed without the own 6A engine", () => {
  it("disabled by default: a leftover legacy key selects nothing, zero fetch", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    const fetchMock = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    expect(await createAlias("jan", "jan@example.com", "user-1")).toEqual({
      ok: false,
      reason: "not_configured",
    });
    expect(await deleteAlias("jan")).toEqual({ ok: false, reason: "not_configured" });
    expect(await pauseAlias("jan")).toEqual({ ok: false, reason: "not_configured" });
    expect((await aliasHealth()).configured).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("the retired legacy provider value is invalid, never a guess, zero fetch", async () => {
    process.env["MAIL_ALIAS_PROVIDER"] = "improvmx";
    process.env["IMPROVMX_API_KEY"] = "test-key";
    const fetchMock = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    expect(await createAlias("jan", "jan@example.com", "user-1")).toEqual({
      ok: false,
      reason: "not_configured",
    });
    expect(await pauseAlias("jan")).toEqual({ ok: false, reason: "not_configured" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("G1: saving member domains twice stays pending, never fake-active, zero fetch", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    const fetchMock = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    const first = await saveAliasDomains("user-1", ["rout.be", "dlp.li"]);
    expect(first.ok && first.state.aliases.every((a) => a.status === "pending")).toBe(true);
    const second = await saveAliasDomains("user-1", ["rout.be", "dlp.li"]);
    expect(second.ok && second.state.aliases.every((a) => a.status === "pending")).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sidecar 409 fails closed as alias_conflict and never overwrites", async () => {
    process.env["MAIL_ALIAS_PROVIDER"] = "stalwart";
    process.env["MAIL_6A_ALIAS_ENDPOINT"] = "http://127.0.0.1:8899";
    process.env["MAIL_6A_ALIAS_TOKEN"] = "test-token";
    const methods: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        methods.push(init?.method ?? "GET");
        return new Response("conflict", { status: 409 });
      }),
    );
    expect(await createAlias("jan", "jan@example.com", "user-1")).toEqual({
      ok: false,
      reason: "alias_conflict",
    });
    // Exactly one create attempt: no PUT/overwrite retry of any kind.
    expect(methods).toEqual(["POST"]);
  });

  it("sidecar ack must echo the alias; a matching ack succeeds", async () => {
    process.env["MAIL_ALIAS_PROVIDER"] = "stalwart";
    process.env["MAIL_6A_ALIAS_ENDPOINT"] = "http://127.0.0.1:8899";
    process.env["MAIL_6A_ALIAS_TOKEN"] = "test-token";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ ok: true, alias: "someone-else@rout.be" })),
    );
    expect((await createAlias("jan", "jan@example.com", "user-1")).ok).toBe(false);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ ok: true, alias: "jan@rout.be" })),
    );
    expect(await createAlias("jan", "jan@example.com", "user-1")).toEqual({
      ok: true,
      alias: "jan@rout.be",
      forward: "jan@example.com",
    });
  });

  it("refuses reserved system names before any provider call", async () => {
    process.env["MAIL_ALIAS_PROVIDER"] = "stalwart";
    process.env["MAIL_6A_ALIAS_ENDPOINT"] = "http://127.0.0.1:8899";
    process.env["MAIL_6A_ALIAS_TOKEN"] = "test-token";
    const fetchMock = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    expect(await createAlias("hallo", "attacker@example.com")).toEqual({
      ok: false,
      reason: "reserved_alias",
    });
    expect(await pauseAlias("hallo")).toEqual({ ok: false, reason: "reserved_alias" });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("L5 fallback requires a confirmed account address", () => {
  it("alias fallback checks email_confirmed_at", () => {
    const src = readFileSync("src/lib/alias.server.ts", "utf8");
    expect(src).toContain("email_confirmed_at");
    expect(src).toContain("unconfirmed_forward");
  });
});
