import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

// Stateful in-memory stand-in for the rows these flows touch. The ownership
// select honours a `status = 'active'` filter exactly like Postgres would, so
// the G1 double-save test fails if that filter ever disappears again.
const db = vi.hoisted(() => ({
  tokenConsumed: false,
  aliases: [] as { user_id: string; handle: string; domain: string; forward_to: string; status: string; sync_error: string | null }[],
}));

vi.mock("@/lib/neon", () => ({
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

import { isReservedSlug, MAIL_SYSTEM_SLUGS } from "./reserved-slugs";
import { FRAME_ANCESTORS, securityHeaders } from "./security-headers";
import { isApprovedHost } from "./app-url";
import { confirmForwardGet, confirmForwardPost } from "./forwarding-confirm-route.server";
import { confirmForwardingToken, hashForwardingToken } from "./forwarding.server";
import { aliasHealth, createAlias, deleteAlias, pauseAlias } from "./alias.server";
import { saveAliasDomains } from "./email-aliases.server";

const TOKEN = "a".repeat(40);

afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env["IMPROVMX_API_KEY"];
  delete process.env["MAIL_ALIAS_PROVIDER"];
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

describe("H3 alias provisioning never blindly overwrites on 409", () => {
  it("fails closed without ownership proof and sends no PUT", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    process.env["MAIL_ALIAS_PROVIDER"] = "improvmx";
    const methods: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        methods.push(init?.method ?? "GET");
        if ((init?.method ?? "GET") === "POST") return new Response("conflict", { status: 409 });
        return Response.json({ alias: { alias: "jan", forward: "someone-else@example.com" } });
      }),
    );
    const result = await createAlias("jan", "jan@example.com");
    expect(result).toEqual({ ok: false, reason: "alias_conflict" });
    expect(methods).not.toContain("PUT");
  });

  it("G1: saving twice cannot earn ownership of an existing alias", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    process.env["MAIL_ALIAS_PROVIDER"] = "improvmx";
    const methods: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        methods.push(init?.method ?? "GET");
        if ((init?.method ?? "GET") === "POST") return new Response("conflict", { status: 409 });
        if ((init?.method ?? "GET") === "PUT") return Response.json({ success: true });
        return Response.json({ alias: { alias: "jan", forward: "someone-else@example.com" } });
      }),
    );
    // First save hits the 409 and stores a failed row; the second save must
    // not treat that self-created row as ownership proof and overwrite.
    await saveAliasDomains("user-1", ["rout.be", "dlp.li"]);
    expect(db.aliases.every((r) => r.status === "failed")).toBe(true);
    const second = await saveAliasDomains("user-1", ["rout.be", "dlp.li"]);
    expect(methods).not.toContain("PUT");
    expect(second.ok && second.state.aliases.every((a) => a.status === "failed")).toBe(true);
  });

  it("G1: a pending row is not ownership proof in createAlias either", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    process.env["MAIL_ALIAS_PROVIDER"] = "improvmx";
    db.aliases.push({
      user_id: "user-1",
      handle: "jan",
      domain: "rout.be",
      forward_to: "attacker@example.com",
      status: "pending",
      sync_error: null,
    });
    const methods: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        methods.push(init?.method ?? "GET");
        if ((init?.method ?? "GET") === "POST") return new Response("conflict", { status: 409 });
        return Response.json({ alias: { alias: "jan", forward: "someone-else@example.com" } });
      }),
    );
    const result = await createAlias("jan", "attacker@example.com", "user-1");
    expect(result).toEqual({ ok: false, reason: "alias_conflict" });
    expect(methods).not.toContain("PUT");
  });

  it("refuses reserved system names before any provider call", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    process.env["MAIL_ALIAS_PROVIDER"] = "improvmx";
    const fetchMock = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    expect(await createAlias("hallo", "attacker@example.com")).toEqual({
      ok: false,
      reason: "reserved_alias",
    });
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

describe("ImprovMX is never the code default", () => {
  it("key present but provider unset: no provider call anywhere, alias pending", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    const fetchMock = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    expect(await createAlias("jan", "jan@example.com")).toEqual({
      ok: false,
      reason: "not_configured",
    });
    expect(await deleteAlias("jan")).toEqual({ ok: false, reason: "not_configured" });
    expect(await pauseAlias("jan")).toEqual({ ok: false, reason: "not_configured" });
    const health = await aliasHealth();
    expect(health.configured).toBe(false);
    expect(health.error).toBe("alias provider disabled");
    const saved = await saveAliasDomains("user-1", ["rout.be", "dlp.li"]);
    expect(saved.ok && saved.state.aliases.every((a) => a.status === "pending")).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("invalid provider value fails closed instead of falling through to ImprovMX", async () => {
    process.env["IMPROVMX_API_KEY"] = "test-key";
    process.env["MAIL_ALIAS_PROVIDER"] = "cloudflare";
    const fetchMock = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    expect(await createAlias("jan", "jan@example.com")).toEqual({
      ok: false,
      reason: "not_configured",
    });
    expect(await deleteAlias("jan")).toEqual({ ok: false, reason: "not_configured" });
    expect((await aliasHealth()).error).toBe("alias provider invalid");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
