// @vitest-environment node
/** P1a: verify-selfhost accepts the per-role login, refuses sideways-capable ones. */
import { describe, expect, it } from "vitest";
import { safeRuntimeRole, type RoleFacts } from "../../scripts/verify-selfhost";

const base: RoleFacts = {
  login: "rout_runtime_app", active: "rout_runtime_app", superuser: false,
  bypass: false, owns_tables: false, owner_membership: false, tls: true,
  memberships: ["rout_app"],
};

describe("safeRuntimeRole", () => {
  it("accepts legacy rout_app login and per-role login with exactly rout_app", () => {
    expect(safeRuntimeRole({ ...base, login: "rout_app", active: "rout_app", memberships: [] })).toBe(true);
    expect(safeRuntimeRole(base)).toBe(true);
  });
  it("refuses a login that can step sideways or owns anything", () => {
    expect(safeRuntimeRole({ ...base, memberships: ["rout_app", "rout_system"] })).toBe(false);
    expect(safeRuntimeRole({ ...base, memberships: ["rout_auth"] })).toBe(false);
    expect(safeRuntimeRole({ ...base, memberships: [] })).toBe(false);
    expect(safeRuntimeRole({ ...base, owner_membership: true })).toBe(false);
    expect(safeRuntimeRole({ ...base, tls: false })).toBe(false);
    expect(safeRuntimeRole({ ...base, bypass: true })).toBe(false);
  });
});
