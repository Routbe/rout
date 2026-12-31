// @vitest-environment node
/**
 * Zero-IP gate (db/0334, docs/security/ZERO-IP.md): client addresses
 * exist nowhere on disk or in Postgres. This test is the machine
 * check behind that claim — schema snapshot, writers, edge logging
 * and rate-limit storage. Every allowlisted IP-shaped column carries
 * its justification inline; adding a new one fails here first.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const root = join(__dirname, "..", "..");
const read = (path: string) => readFileSync(join(root, path), "utf8");

type Column = { name: string };
type Constraint = { name: string; def: string };
type Table = { schema: string; name: string; columns: Column[]; constraints?: Constraint[] };
type Fn = { schema: string; name: string; def: string };
const snapshot = JSON.parse(read("db/schema.snapshot.json")) as { tables: Table[]; functions: Fn[] };

/**
 * The complete allowlist of IP-shaped columns. Anything else matching
 * /ip/ as a word part must not exist.
 * - allowed_ips: operator-configured OAuth client allowlist (config
 *   the client owner typed, not visitor data).
 * - ip_bucket: keyed HMAC network bucket for agent-sandbox quota,
 *   dies with the 24h sandbox row; never an address.
 * - ip_hash / ipAddress: historical columns pinned to NULL by an
 *   always-null CHECK (db/0334); asserted below per table.
 * - anchor_ip_hash: session context binding (db/0331, S1) — keyed
 *   HMAC of the /24-/48 prefix only, never an address, dies with the
 *   session row (30-day absolute cap). Same class as ip_bucket.
 */
const ALLOWLIST = new Set(["allowed_ips", "ip_bucket", "ip_hash", "ipAddress", "anchor_ip_hash"]);
const ALWAYS_NULL: Record<string, string> = {
  "neon_auth.session": "session_ipaddress_always_null",
  "public.user_sessions": "user_sessions_ip_hash_always_null",
  "public.identity_disclosure_logs": "identity_disclosure_logs_ip_hash_always_null",
  "public.identity_link_events": "identity_link_events_ip_hash_always_null",
  "public.security_audit_logs": "security_audit_logs_ip_hash_always_null",
};

describe("zero-IP schema gate", () => {
  it("no IP-shaped column exists outside the justified allowlist", () => {
    const offenders: string[] = [];
    for (const table of snapshot.tables) {
      for (const column of table.columns) {
        const parts = column.name.split("_");
        const ipShaped = parts.includes("ip") || column.name === "ipAddress" || column.name === "clientIp";
        if (ipShaped && !ALLOWLIST.has(column.name)) {
          offenders.push(`${table.schema}.${table.name}.${column.name}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it("every retained ip_hash/ipAddress column is pinned to NULL by a CHECK", () => {
    for (const [qualified, constraint] of Object.entries(ALWAYS_NULL)) {
      const [schema, name] = qualified.split(".");
      const table = snapshot.tables.find((t) => t.schema === schema && t.name === name);
      expect(table, qualified).toBeDefined();
      const found = (table!.constraints ?? []).find((c) => c.name === constraint);
      expect(found, `${qualified} ${constraint}`).toBeDefined();
      expect(found!.def).toMatch(/IS NULL/i);
    }
  });

  it("rate-limit and raw-IP tables and functions are gone", () => {
    const tables = new Set(snapshot.tables.map((t) => `${t.schema}.${t.name}`));
    expect(tables.has("public.rate_limits")).toBe(false);
    expect(tables.has("public.upload_rate_limits")).toBe(false);
    const fns = new Set(snapshot.functions.map((f) => f.name));
    expect(fns.has("rout_rate_limit_check_and_increment")).toBe(false);
    expect(fns.has("rout_rate_limit_peek")).toBe(false);
  });
});

describe("zero-IP writer gate", () => {
  it("Better Auth cannot persist a session address", () => {
    const auth = read("src/lib/better-auth.server.ts");
    expect(auth).toContain("disableIpTracking: true");
    expect(auth).not.toContain("ipAddressHeaders");
  });

  it("no writer hashes or stores a client address", () => {
    const writers = [
      "src/lib/audit-log.server.ts",
      "src/lib/identity/links.server.ts",
      "src/lib/auth/oidc-identifiers.server.ts",
      "src/lib/admin-members.server.ts",
      "src/lib/admin-access.server.ts",
    ];
    for (const path of writers) {
      const text = read(path);
      expect(text, path).not.toMatch(/sha\(`ip:/);
      expect(text, path).not.toContain("hashIp");
      expect(text, path).not.toContain("salted(e.ip)");
      expect(text, path).not.toContain('"ipAddress" as ip');
      expect(text, path).not.toContain("select user_agent, ip_hash");
    }
  });

  it("rate limiting touches no database and stores no subject map", () => {
    const facade = read("src/shared/platform/rate-limit-db.server.ts");
    expect(facade).not.toContain("rout_rate_limit");
    expect(facade).not.toMatch(/from "@\/lib\/neon"/);
    const sketch = read("src/shared/platform/rate-limit-sketch.server.ts");
    expect(sketch).toContain("CountMinSketch");
    expect(sketch).not.toMatch(/writeFile|appendFile|createWriteStream/);
    const guard = read("src/shared/platform/rate-limit.server.ts");
    expect(guard).not.toMatch(/new Map<string, Hit>/);
  });
});

describe("zero-IP logging gate", () => {
  it("Caddy logs delete remote address, forwarding headers and credentials", () => {
    for (const path of ["Caddyfile", "infra/edge/Caddyfile"]) {
      const text = read(path);
      expect(text, path).toContain("request>remote_ip delete");
      expect(text, path).toContain("request>headers>X-Real-Ip delete");
      expect(text, path).toContain("request>headers>Cookie delete");
      expect(text, path).toContain("request>headers>Authorization delete");
      // No unfiltered JSON access log may remain.
      expect(text, path).not.toMatch(/^\s*format json\s*$/m);
    }
  });

  it("Postgres connection logging is explicitly off at the edge of disk", () => {
    const patroni = read("infra/postgres-ha/patroni/patroni.yml.example");
    expect(patroni).toContain('log_connections: "off"');
    expect(patroni).toContain('log_disconnections: "off"');
    expect(patroni).toContain('log_hostname: "off"');
    expect(patroni).not.toMatch(/log_line_prefix:.*%[hr]/);
  });
});
