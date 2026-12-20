// @vitest-environment node
/**
 * Track D db-audit gate (db/0334): tools/db-audit classifies all 285
 * snapshot tables into identity/public/audit, measures cross-domain FKs,
 * FORCE RLS gaps, TO public policies and the 598 SECURITY DEFINER
 * GUC-trust shapes. Pins are the measured 0334 numbers; a migration that
 * moves one updates the pin in the same PR with the reason.
 *
 * The synthetic cases are the negative proof that the detector actually
 * detects: a planted unclassified table, TO public policy, missing FORCE
 * RLS and cross-domain FK must each show up in the report (a gate that
 * only ever sees the real snapshot could be counting nothing).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error zero-dependency .mjs tool, no type declarations
import { auditSnapshot, checkReport } from "../../tools/db-audit/audit.mjs";

const ROOT = join(__dirname, "..", "..");
const snapshot = JSON.parse(readFileSync(join(ROOT, "db", "schema.snapshot.json"), "utf8"));
const classification = JSON.parse(
  readFileSync(join(ROOT, "tools", "db-audit", "classification.json"), "utf8"),
);
const report = auditSnapshot(snapshot, classification);

describe("db-audit 0334 classification", () => {
  it("classifies exactly 285 tables: 183 identity, 81 public, 21 audit, none unclassified", () => {
    expect(report.tables.total).toBe(285);
    expect(report.tables.byDomain).toEqual({ audit: 21, identity: 183, public: 81 });
    expect(report.tables.unclassified).toEqual([]);
    expect(report.tables.staleRegistry).toEqual([]);
    expect(report.tables.invalidDomain).toEqual([]);
    expect(classification.schemaLevel).toBe(334);
  });

  it("measures 274 FKs, 89 cross-domain, zero unresolved", () => {
    expect(report.foreignKeys.total).toBe(274);
    expect(report.foreignKeys.crossDomain).toBe(89);
    expect(report.foreignKeys.crossDomainByPair).toEqual({
      "audit -> identity": 7,
      "audit -> public": 1,
      "identity -> public": 25,
      "public -> identity": 56,
    });
    expect(report.foreignKeys.unresolved).toEqual([]);
    // The dominant split blocker: public product rows FK-ing the identity core.
    expect(
      report.foreignKeys.crossDomainEdges.filter(
        (e: { to: string }) => e.to === "public.users",
      ).length,
    ).toBeGreaterThan(40);
  });

  it("detects FORCE RLS missing on 278/285 and 173 TO public policies on 119 tables", () => {
    expect(report.rls.enabled).toBe(272);
    expect(report.rls.disabled).toHaveLength(13);
    expect(report.rls.forceRls).toHaveLength(7);
    expect(report.rls.forceRlsMissing).toBe(278);
    expect(report.rls.enabledNoPolicies).toHaveLength(85);
    expect(report.rls.policies).toBe(369);
    expect(report.rls.policiesToPublic).toBe(173);
    expect(report.rls.policiesToPublicTables).toHaveLength(119);
  });

  it("measures 598 definers and their GUC-trust shapes", () => {
    expect(report.definers.total).toBe(598);
    expect(report.definers.bySchema).toEqual({ public: 515, vault_enclave: 83 });
    expect(report.definers.gucCaller).toBe(254);
    // Empty rout.current_user_id context skips the guard = trusted system.
    expect(report.definers.emptyContextSystem).toBe(140);
    expect(report.definers.emptyContextSystemNames).toContain("public.rout_any_admin");
    // Admin-ness decided from the same app-set, forgeable GUC.
    expect(report.definers.adminFromGuc).toBe(145);
    expect(report.definers.searchPathPinned).toBe(598);
  });

  it("flags public-domain tables still carrying PII/secret-shaped columns", () => {
    const flagged = report.publicSensitive.map((x: { table: string }) => x.table);
    expect(flagged).toContain("public.profiles");
    expect(flagged).toContain("public.bookings");
    expect(flagged.length).toBe(12);
  });

  it("checkReport passes on the real snapshot and fails on a moved pin", () => {
    expect(checkReport(report).failures).toEqual([]);
    const moved = checkReport(report, { tables: 286 });
    expect(moved.failures).toEqual(["tables: pinned 286, measured 285"]);
  });
});

describe("db-audit detector negatives (planted findings must be seen)", () => {
  const table = (over: Record<string, unknown>) => ({
    schema: "public",
    name: "planted",
    columns: [{ name: "id" }],
    constraints: [],
    rls: true,
    forceRls: false,
    policies: [],
    grants: {},
    ...over,
  });

  it("sees an unclassified table, a stale registry entry and an invalid domain", () => {
    const r = auditSnapshot(
      { tables: [table({})], functions: [] },
      { schemaLevel: 334, tables: { "public.ghost": "nowhere" } },
    );
    expect(r.tables.unclassified).toEqual(["public.planted"]);
    expect(r.tables.staleRegistry).toEqual(["public.ghost"]);
    expect(r.tables.invalidDomain).toEqual(["public.ghost=nowhere"]);
    expect(checkReport(r, {}).failures.length).toBe(3);
  });

  it("sees TO public, missing FORCE RLS, RLS-off and a cross-domain FK", () => {
    const r = auditSnapshot(
      {
        tables: [
          table({
            name: "users",
            rls: false,
            policies: [{ name: "p", roles: ["public"], cmd: "ALL" }],
          }),
          table({
            name: "bookings",
            constraints: [
              { name: "fk", kind: "f", def: "FOREIGN KEY (user_id) REFERENCES users(id)" },
            ],
          }),
        ],
        functions: [
          {
            schema: "public",
            name: "planted_definer",
            args: "",
            def: "CREATE FUNCTION public.planted_definer() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path TO 'pg_catalog', 'pg_temp' AS $$ begin if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then raise exception 'x' using errcode = '42501'; end if; end $$",
          },
        ],
      },
      {
        schemaLevel: 334,
        tables: { "public.users": "identity", "public.bookings": "public" },
      },
    );
    expect(r.rls.disabled).toEqual(["public.users"]);
    expect(r.rls.forceRlsMissing).toBe(2);
    expect(r.rls.policiesToPublic).toBe(1);
    expect(r.foreignKeys.crossDomain).toBe(1);
    expect(r.foreignKeys.crossDomainEdges[0]).toMatchObject({
      from: "public.bookings",
      to: "public.users",
      fromDomain: "public",
      toDomain: "identity",
    });
    expect(r.definers.total).toBe(1);
    expect(r.definers.emptyContextSystem).toBe(1);
    expect(r.definers.adminFromGuc).toBe(1);
  });
});
