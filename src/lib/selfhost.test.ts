// @vitest-environment node
import { describe, expect, it, vi } from "vitest";
import { tlsDomain, selfhostConfigIssues, selfhostHealthValid } from "./selfhost-policy";
import { tlsAllowResponse } from "./tls-allow.server";
import { safeRuntimeRole } from "../../scripts/verify-selfhost";
import { runNightly } from "../../scripts/cleanup-nightly";

const request = (domain: string) => new Request(`http://app:3000/api/internal/tls-allow?domain=${encodeURIComponent(domain)}`);
const valid = {
  PUBLIC_ORIGIN: "https://rout.be", DATABASE_URL: "postgres://rout_app:example@database/rout",
  CRON_SECRET: "c".repeat(48), BETTER_AUTH_SECRET: "b".repeat(48), ROUT_EVIDENCE_KEK: "a".repeat(64),
  ROUT_VAULT_KEK: "v".repeat(48), ROUT_SUBJECT_MASTER_KEY: "s".repeat(48),
};

describe("self-host certificate authorization", () => {
  it("only allows an exact currently attached verified workspace domain", async () => {
    const resolve = vi.fn(async (domain: string) => domain === "verified.example");
    expect((await tlsAllowResponse(request("VERIFIED.EXAMPLE"), true, resolve)).status).toBe(204);
    expect((await tlsAllowResponse(request("unverified.example"), true, resolve)).status).toBe(403);
    expect((await tlsAllowResponse(request("sub.verified.example"), true, resolve)).status).toBe(403);
  });
  it("refuses a detached domain immediately without a positive cache", async () => {
    const resolve = vi.fn().mockResolvedValueOnce(true).mockResolvedValueOnce(false);
    expect((await tlsAllowResponse(request("verified.example"), true, resolve)).status).toBe(204);
    expect((await tlsAllowResponse(request("verified.example"), true, resolve)).status).toBe(403);
  });
  it("is disabled on existing deployments and performs no lookup", async () => {
    const resolve = vi.fn();
    expect((await tlsAllowResponse(request("verified.example"), false, resolve)).status).toBe(403);
    expect(resolve).not.toHaveBeenCalled();
  });
  it("fails closed on database failure", async () => {
    expect((await tlsAllowResponse(request("verified.example"), true, async () => { throw new Error("private"); })).status).toBe(403);
  });
  it("rejects duplicate domain arguments", async () => {
    const resolve = vi.fn();
    const r = new Request("http://app/api/internal/tls-allow?domain=a.example&domain=b.example");
    expect((await tlsAllowResponse(r, true, resolve)).status).toBe(403);
    expect(resolve).not.toHaveBeenCalled();
  });
  it.each(["*.example.com", "https://example.com", "example.com:443", "127.0.0.1", "[::1]", "localhost", "a.local", "a.internal", "a..com", "-a.com", "a.com.", "exаmple.com", " example.com", "example.com/path", "a%2ecom"])("rejects invalid host %s", (host) => {
    expect(tlsDomain(host)).toBeNull();
  });
});

describe("self-host startup checks", () => {
  it("accepts independent secrets, HTTPS and a rout_app login", () => expect(selfhostConfigIssues(valid)).toEqual([]));
  it.each(["CRON_SECRET", "BETTER_AUTH_SECRET", "ROUT_EVIDENCE_KEK", "ROUT_VAULT_KEK", "ROUT_SUBJECT_MASTER_KEY"])("refuses missing %s", (key) => {
    expect(selfhostConfigIssues({ ...valid, [key]: "" })).toContain(`${key}_invalid`);
  });
  it("keeps existing valid evidence key formats", () => expect(selfhostConfigIssues({ ...valid, ROUT_EVIDENCE_KEK: "Z".repeat(48) })).toEqual([]));
  it("refuses reusing the auth secret for cron", () => expect(selfhostConfigIssues({ ...valid, CRON_SECRET: valid.BETTER_AUTH_SECRET })).toContain("secrets_not_independent"));
  it("refuses plaintext public HTTP", () => expect(selfhostConfigIssues({ ...valid, PUBLIC_ORIGIN: "http://rout.be" })).toContain("PUBLIC_ORIGIN_invalid"));
  it("refuses an owner connection string", () => expect(selfhostConfigIssues({ ...valid, DATABASE_URL: "postgres://neondb_owner@example/rout" })).toContain("DATABASE_URL_role_invalid"));
  const safe = { login: "rout_app", active: "rout_app", superuser: false, bypass: false, owns_tables: false, owner_membership: false, tls: true };
  it("accepts only a live least-privilege TLS database session", () => expect(safeRuntimeRole(safe)).toBe(true));
  it.each(["superuser", "bypass", "owns_tables", "owner_membership"])("refuses live %s privilege", (key) => expect(safeRuntimeRole({ ...safe, [key]: true })).toBe(false));
  it("refuses a switched-down owner session", () => expect(safeRuntimeRole({ ...safe, login: "neondb_owner" })).toBe(false));
  it("refuses a non-TLS database session", () => expect(safeRuntimeRole({ ...safe, tls: false })).toBe(false));
  it("refuses a too-short subject key before connecting", () => expect(selfhostConfigIssues({ ...valid, ROUT_SUBJECT_MASTER_KEY: "s".repeat(31) })).toContain("ROUT_SUBJECT_MASTER_KEY_invalid"));
  it("accepts openbao-transit custody without static KEKs and refuses every mixed shape", () => {
    const transit = {
      ...valid,
      ROUT_KEK_PROVIDER: "openbao-transit",
      ROUT_VAULT_KEK: "",
      OPENBAO_ADDR: "https://10.10.2.21:8200",
      OPENBAO_ROLE_ID_FILE: "/run/rout-secrets/openbao-role-id",
      OPENBAO_SECRET_ID_FILE: "/run/rout-secrets/openbao-secret-id",
    };
    expect(selfhostConfigIssues(transit)).toEqual([]);
    expect(selfhostConfigIssues({ ...transit, ROUT_VAULT_KEK: "v".repeat(48) })).toContain("ROUT_VAULT_KEK_forbidden");
    expect(selfhostConfigIssues({ ...transit, PSP_ENCRYPTION_KEY: "p".repeat(40) })).toContain("PSP_ENCRYPTION_KEY_forbidden");
    expect(selfhostConfigIssues({ ...transit, OPENBAO_ADDR: "http://10.10.2.21:8200" })).toContain("OPENBAO_ADDR_invalid");
    expect(selfhostConfigIssues({ ...transit, OPENBAO_SECRET_ID_FILE: "" })).toContain("OPENBAO_SECRET_ID_FILE_invalid");
    expect(selfhostConfigIssues({ ...valid, OPENBAO_ADDR: "https://10.10.2.21:8200" })).toContain("OPENBAO_ADDR_invalid");
    expect(selfhostConfigIssues({ ...valid, ROUT_KEK_PROVIDER: "vault" })).toContain("ROUT_KEK_PROVIDER_invalid");
  });
  it("boots admin without KEK material and refuses it if present", () => {
    const admin = { APP_MODE: "admin", PUBLIC_ORIGIN: "https://rout.dlp.li", DATABASE_URL: valid.DATABASE_URL, BETTER_AUTH_SECRET: valid.BETTER_AUTH_SECRET };
    expect(selfhostConfigIssues(admin)).toEqual([]);
    expect(selfhostConfigIssues({ ...admin, ROUT_VAULT_KEK: "v".repeat(48) })).toContain("ROUT_VAULT_KEK_forbidden");
    expect(selfhostConfigIssues({ ...admin, CRON_SECRET: valid.CRON_SECRET })).toContain("CRON_SECRET_forbidden");
  });
  it("accepts only the expected operational health release", () => {
    expect(selfhostHealthValid(200, { status: "operational", schema: "0304" }, "0304")).toBe(true);
    expect(selfhostHealthValid(200, { status: "operational", schema: "0303" }, "0304")).toBe(false);
    expect(selfhostHealthValid(200, { status: "degraded", schema: "0304" }, "0304")).toBe(false);
    expect(selfhostHealthValid(500, { status: "operational", schema: "0304" }, "0304")).toBe(false);
    expect(selfhostHealthValid(302, { status: "operational", schema: "0304" }, "0304")).toBe(false);
    expect(selfhostHealthValid(200, null, "0304")).toBe(false);
  });
});

describe("independent nightly scheduler CLI", () => {
  it("uses authenticated POST without URL secrets and reports success", async () => {
    const send = vi.fn(async (_url: URL | RequestInfo, _options?: RequestInit) => Response.json({ ok: true }));
    expect(await runNightly(valid, send)).toBe(0);
    const [url, options] = send.mock.calls[0] ?? [];
    expect(String(url)).toBe("http://app:3000/api/public/cron/cleanup-assets");
    expect(options?.method).toBe("POST");
    expect(options?.headers).toEqual({ authorization: `Bearer ${valid.CRON_SECRET}` });
    expect(options?.redirect).toBe("manual");
  });
  it("returns non-zero for the HTTP 500 attestation failure contract", async () => {
    expect(await runNightly(valid, async () => Response.json({ ok: false, failed: ["organisation_trust_failed"] }, { status: 500 }))).toBe(1);
  });
  it("returns non-zero for an unsuccessful body even with HTTP 200", async () => expect(await runNightly(valid, async () => Response.json({ ok: false }))).toBe(1));
  it("never forwards the secret through a redirect", async () => expect(await runNightly(valid, async () => new Response(null, { status: 302, headers: { location: "https://attacker.example" } }))).toBe(1));
  it("fails closed without credentials or with an insecure remote origin", async () => {
    const send = vi.fn();
    expect(await runNightly({}, send)).toBe(1);
    expect(await runNightly({ ...valid, CLEANUP_ORIGIN: "http://outside.example" }, send)).toBe(1);
    expect(send).not.toHaveBeenCalled();
  });
  it("returns non-zero on network failures", async () => expect(await runNightly(valid, async () => { throw new Error("private"); })).toBe(1));
});