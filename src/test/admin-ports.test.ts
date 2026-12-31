// @vitest-environment node
/**
 * Hexagonal admin ports fail closed: unwired ports throw, inputs are
 * DTO-parsed before an adapter sees them, and non-plain outputs (live
 * handles, class instances, unallowlisted SQL fragments) are refused.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  PortDtoError,
  PortNotWiredError,
  adminRepository,
  domainEventPort,
  registerAdminPorts,
  resetAdminPortsForTests,
  sealedVaultPort,
  sessionAuthPort,
  wiredAdminPorts,
  type SessionAuthPort,
} from "@/shared/ports/admin-ports";

afterEach(() => resetAdminPortsForTests());

const sessionAdapter = (overrides: Partial<SessionAuthPort> = {}): SessionAuthPort => ({
  runRequireAuth: async (next) =>
    next({
      userId: "user-1",
      user: {
        id: "user-1",
        email: "admin@example.eu",
        emailConfirmedAt: null,
        userMetadata: {},
        appMetadata: {},
        createdAt: "2026-01-01T00:00:00Z",
        lastSignInAt: null,
      },
      claims: {
        sub: "user-1",
        email: "admin@example.eu",
        email_confirmed_at: null,
        email_verified: false,
      },
    }),
  runRequireSudo: async (_label, _userId, next) => next({ sudoJti: "sudo-1" }),
  currentUser: async () => null,
  memberTwoFactorEnabled: async () => true,
  claimBootstrapAdmin: async () => false,
  configuredOwnerEmails: async () => ["owner@example.eu"],
  ...overrides,
});

describe("admin ports fail closed", () => {
  it("unwired ports throw instead of falling back", () => {
    expect(() => sessionAuthPort()).toThrow(PortNotWiredError);
    expect(() => sealedVaultPort()).toThrow(/admin_port_not_wired:sealedVault/);
    expect(() => domainEventPort()).toThrow(PortNotWiredError);
    expect(wiredAdminPorts()).toEqual([]);
  });

  it("registering a different adapter for a wired port throws", () => {
    const adapter = sessionAdapter();
    registerAdminPorts({ sessionAuth: adapter });
    registerAdminPorts({ sessionAuth: adapter }); // same object: no-op
    expect(() => registerAdminPorts({ sessionAuth: sessionAdapter() })).toThrow(
      /admin_port_already_wired:sessionAuth/,
    );
    expect(wiredAdminPorts()).toEqual(["sessionAuth"]);
  });

  it("auth context with mismatched subject is refused before the handler", async () => {
    registerAdminPorts({
      sessionAuth: sessionAdapter({
        runRequireAuth: async (next) =>
          next({
            userId: "user-1",
            user: {
              id: "user-2",
              email: "admin@example.eu",
              emailConfirmedAt: null,
              userMetadata: {},
              appMetadata: {},
              createdAt: "2026-01-01T00:00:00Z",
              lastSignInAt: null,
            },
            claims: {
              sub: "user-1",
              email: "admin@example.eu",
              email_confirmed_at: null,
              email_verified: false,
            },
          }),
      }),
    });
    const handler = vi.fn(async () => "reached");
    await expect(sessionAuthPort().runRequireAuth(handler)).rejects.toThrow(PortDtoError);
    expect(handler).not.toHaveBeenCalled();
  });

  it("inputs are parsed before the adapter is called", async () => {
    const listIdentities = vi.fn(async () => []);
    registerAdminPorts({
      domainEvent: {
        listIdentities,
        deliverPaymentInvoice: async () => ({
          invoiceNumber: "x",
          attached: false,
          emailed: false,
        }),
        fetchWebhookEvents: async () => [],
        probeServices: async () => ({ services: [], missingRequired: [], missingOptional: [] }),
        fetchRootClaims: async () => [],
        promoteClaim: async () => {},
        resendClaimMails: async () => ({ admin_email: "sent", user_email: "sent" }),
        revertAgentMutation: async () => ({ ok: false as const, status: 400, message: "no" }),
        listRecoveryRequests: async () => [],
        approveRecoveryRequest: async () => ({ ok: false as const }),
        denyRecoveryRequest: async () => ({ ok: false }),
      },
    });
    await expect(domainEventPort().listIdentities("")).rejects.toThrow();
    await expect(domainEventPort().resendClaimMails("not-a-uuid")).rejects.toThrow();
    expect(listIdentities).not.toHaveBeenCalled();
  });

  it("non-plain adapter outputs are refused", async () => {
    registerAdminPorts({
      sealedVault: {
        readAdminPrivateProfiles: async () => new Map() as never,
        adminPrivateProfilesText: async () => "(select * from public.profiles)",
        readProfileFieldsByIds: async () => ({}),
        openProfileRows: async (rows) => rows,
        profileFieldPatch: async () => ({}),
        sealedSelectList: async () => ", email_sealed; drop table profiles",
        adminTrustReviews: async () => [],
        adminOpenTrustEvidence: async () => null,
        adminDecideTrustEvidence: async () => ({ result: "ok" }),
        listSdmBatches: async () => [],
        createSdmBatch: async () => ({ batchId: "batch-1" }),
        exportStationBundle: async () => ({}),
        listSdmStations: async () => [],
        registerSdmStation: async () => ({ stationId: "s", fingerprint: "f" }),
        retireSdmStation: async () => true,
        importSdmManifest: async () => ({ ok: true, imported: 0 }),
        uploadBadgeImage: async () => ({ ok: false as const, message: "no" }),
      },
    });
    await expect(sealedVaultPort().readAdminPrivateProfiles(["user-1"])).rejects.toThrow(
      PortDtoError,
    );
    await expect(sealedVaultPort().adminPrivateProfilesText()).rejects.toThrow(/not_allowlisted/);
    await expect(sealedVaultPort().sealedSelectList(["email"])).rejects.toThrow(/not_allowlisted/);
  });

  it("repository descriptors are schema-checked before execution", async () => {
    const execute = vi.fn(async () => ({ data: [], error: null, count: 0, status: 200 }));
    registerAdminPorts({
      adminRepository: {
        execute,
        executeRpc: async () => ({ data: null, error: null, count: null, status: 200 }),
        authAdminGetUserById: async () => ({ data: { user: null }, error: null }),
        authAdminListUsers: async () => ({ data: { users: [] }, error: null }),
        authAdminUpdateUserById: async () => ({ data: { user: null }, error: null }),
      },
    });
    await expect(adminRepository().from("profiles;drop").select("*")).rejects.toThrow();
    expect(execute).not.toHaveBeenCalled();
    const ok = await adminRepository().from("profiles").select("id").eq("id", "user-1");
    expect(ok.status).toBe(200);
    expect(execute).toHaveBeenCalledTimes(1);
  });
});
