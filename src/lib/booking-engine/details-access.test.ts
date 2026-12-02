import { describe, expect, it } from "vitest";
import { canReadBookingAsHost } from "./details-access";

const base = {
  userId: "host",
  hostUserId: "host",
  workspaceId: "workspace",
  workspaceAdmin: false,
  workspaceMember: true,
};

describe("booking host access", () => {
  it("lets a current workspace host read guest details", () => {
    expect(canReadBookingAsHost(base)).toBe(true);
  });

  it("refuses guest details after the host leaves the workspace", () => {
    expect(canReadBookingAsHost({ ...base, workspaceMember: false })).toBe(false);
  });

  it("keeps workspace owner and admin access", () => {
    expect(canReadBookingAsHost({ ...base, userId: "admin", hostUserId: "host", workspaceAdmin: true, workspaceMember: true })).toBe(true);
  });

  it("does not require workspace membership for a personal booking", () => {
    expect(canReadBookingAsHost({ ...base, workspaceId: null, workspaceMember: false })).toBe(true);
  });
});
