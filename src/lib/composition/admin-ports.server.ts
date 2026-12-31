/**
 * Server adapters for the rout-admin hexagonal ports — ROUT / Delplanche.
 *
 * This is the os-side composition root: it is the only place that binds
 * SessionAuthPort / AdminRepositoryPort / SealedVaultPort / DomainEventPort
 * (src/shared/ports/admin-ports.ts) to the real session bridge, privileged
 * database, sealed/vault modules and domain services. Importing this file
 * registers the adapters; src/server.ts imports it before any handler runs.
 * Methods dynamic-import their implementation modules, exactly as the
 * admin handlers did before, so registration itself pulls nothing heavy
 * and no server module leaks into a client bundle through this file.
 *
 * Vault keys, session internals and privileged credentials stay here and
 * in the modules below — rout-admin code never imports them.
 */
import {
  registerAdminPorts,
  type AdminRepositoryPort,
  type DomainEventPort,
  type JsonDto,
  type SealedVaultPort,
  type SessionAuthPort,
} from "@/shared/ports/admin-ports";

async function activeWorkspaceCookie(): Promise<string | null> {
  try {
    const { readRequestCookie } = await import("@/lib/request-context");
    const { ACTIVE_WORKSPACE_COOKIE } = await import("@/lib/workspaces.server");
    return (
      readRequestCookie(ACTIVE_WORKSPACE_COOKIE) ?? readRequestCookie("active_workspace_id") ?? null
    );
  } catch {
    return null;
  }
}

const sessionAuth: SessionAuthPort = {
  async runRequireAuth(next) {
    const { currentUser } = await import("@/lib/auth/session.server");
    const { withWarmupGuard } = await import("@/lib/auth/warmup-guard");
    const user = await withWarmupGuard(currentUser());
    if (!user) throw Object.assign(new Error("Unauthorized"), { statusCode: 401 });
    const claims = {
      sub: user.id,
      email: user.email,
      email_confirmed_at: user.emailConfirmedAt,
      email_verified: Boolean(user.emailConfirmedAt),
    };
    const { withDbContext } = await import("@/shared/platform/neon");
    const workspaceId = await activeWorkspaceCookie();
    return withDbContext({ userId: user.id, workspaceId }, async () =>
      next({ userId: user.id, user, claims }),
    );
  },
  async runRequireSudo(label, userId, next) {
    const { ensureSudo } = await import("@/lib/auth/sudo.server");
    const sudo = await ensureSudo(userId, label);
    return next({ sudoJti: sudo.jti });
  },
  async currentUser() {
    const { currentUser } = await import("@/lib/auth/session.server");
    return currentUser();
  },
  async memberTwoFactorEnabled(memberId) {
    const { memberTwoFactorEnabled } = await import("@/lib/auth/second-factor.server");
    return memberTwoFactorEnabled(memberId);
  },
  async claimBootstrapAdmin(userId, token) {
    const { claimBootstrapAdmin } = await import("@/lib/auth/owner-admin.server");
    return claimBootstrapAdmin(userId, token);
  },
  async configuredOwnerEmails() {
    const { configuredOwnerEmails } = await import("@/lib/auth/owner-admin.server");
    return configuredOwnerEmails();
  },
};

const adminRepository: AdminRepositoryPort = {
  async execute(descriptor) {
    const { executeDescriptor } = await import("@/lib/db/execute.server");
    return executeDescriptor(descriptor);
  },
  async executeRpc(descriptor) {
    const { executeRpc } = await import("@/lib/db/execute.server");
    return executeRpc(descriptor, null);
  },
  async authAdminGetUserById(id) {
    const { dbAdmin } = await import("@/lib/db/admin.server");
    return dbAdmin.auth.admin.getUserById(id);
  },
  async authAdminListUsers(options) {
    const { dbAdmin } = await import("@/lib/db/admin.server");
    return dbAdmin.auth.admin.listUsers(options);
  },
  async authAdminUpdateUserById(id, attributes) {
    const { dbAdmin } = await import("@/lib/db/admin.server");
    return dbAdmin.auth.admin.updateUserById(id, attributes);
  },
};

const sealedVault: SealedVaultPort = {
  async readAdminPrivateProfiles(ids) {
    const { readAdminPrivateProfiles } = await import("@/lib/profile-private.server");
    return [...(await readAdminPrivateProfiles(ids)).values()];
  },
  async adminPrivateProfilesText() {
    const { adminPrivateProfilesText } = await import("@/lib/profile-private.server");
    return adminPrivateProfilesText();
  },
  async readProfileFieldsByIds(ids, fields) {
    const { readProfileFieldsByIds } = await import("@/lib/profile-private/sealed-profile.server");
    return readProfileFieldsByIds(ids, fields);
  },
  async openProfileRows(rows, fields) {
    const { openProfileRows } = await import("@/lib/profile-private/sealed-profile.server");
    return openProfileRows(rows, fields);
  },
  async profileFieldPatch(profileId, values) {
    const { profileFieldPatch } = await import("@/lib/profile-private/sealed-profile.server");
    return profileFieldPatch(profileId, values);
  },
  async sealedSelectList(fields) {
    const { sealedSelectList } = await import("@/lib/profile-private/sealed-profile.server");
    return sealedSelectList(fields);
  },
  async adminTrustReviews() {
    const { adminReviews } = await import("@/lib/org-attestation/attestation.server");
    return adminReviews() as Promise<JsonDto[] | null>;
  },
  async adminOpenTrustEvidence(id, sudoJti) {
    const { adminOpenEvidence } = await import("@/lib/org-attestation/attestation.server");
    return adminOpenEvidence(id, sudoJti);
  },
  async adminDecideTrustEvidence(id, approve, code, sudoJti) {
    const { adminDecide } = await import("@/lib/org-attestation/attestation.server");
    return adminDecide(id, approve, code, sudoJti);
  },
  async listSdmBatches(adminId) {
    const { listSdmBatches } = await import("@/lib/vault/sdm-tap.server");
    return listSdmBatches(adminId);
  },
  async createSdmBatch(adminId, label) {
    const { createSdmBatch, createSdmFleetKey } = await import("@/lib/vault/sdm-tap.server");
    const { vaultPort } = await import("@/lib/vault/vault-port.server");
    // One active fleet key serves every batch; it is created once, inside
    // the vault boundary. Only the batch id crosses back to rout-admin.
    const fleets = await vaultPort().sdmFleetKeys();
    const fleetId = fleets[0]?.fleetId ?? (await createSdmFleetKey(adminId));
    return { batchId: await createSdmBatch(adminId, fleetId, label) };
  },
  async exportStationBundle(adminId, batchId, stationId, origin) {
    const { exportStationBundle } = await import("@/lib/vault/sdm-tap.server");
    return exportStationBundle(adminId, batchId, stationId, origin) as Promise<
      Record<string, JsonDto>
    >;
  },
  async listSdmStations(adminId) {
    const { listSdmStations } = await import("@/lib/vault/sdm-tap.server");
    return listSdmStations(adminId);
  },
  async registerSdmStation(adminId, label, publicKey) {
    const { registerSdmStation } = await import("@/lib/vault/sdm-tap.server");
    return registerSdmStation(adminId, label, publicKey);
  },
  async retireSdmStation(adminId, stationId) {
    const { retireSdmStation } = await import("@/lib/vault/sdm-tap.server");
    return retireSdmStation(adminId, stationId);
  },
  async importSdmManifest(adminId, batchId, cards) {
    const { listSdmBatches, importSdmManifest } = await import("@/lib/vault/sdm-tap.server");
    const batch = (await listSdmBatches(adminId)).find((b) => b.batchId === batchId);
    if (!batch || batch.retiredAt) return { ok: false, imported: 0 };
    try {
      const imported = await importSdmManifest(adminId, batch.fleetId, batch.batchId, cards);
      return { ok: true, imported };
    } catch {
      return { ok: false, imported: 0 };
    }
  },
  async uploadBadgeImage(base64) {
    const s = await import("@/lib/storage/s3.server");
    const bytes = s.base64ToBytes(base64);
    // Bewaar de originele bytes: geen canvas, JPEG-conversie of achtergrond.
    const svg = new TextDecoder().decode(bytes).trim();
    // Linear prefix scan (optional XML declaration, then comments, then
    // <svg): the equivalent regex backtracks exponentially on crafted
    // comment runs, which CodeQL flags in this admin upload path.
    let svgRest = svg;
    if (/^<\?xml/i.test(svgRest)) {
      const end = svgRest.indexOf("?>");
      svgRest = end >= 0 ? svgRest.slice(end + 2).trimStart() : "";
    }
    while (svgRest.startsWith("<!--")) {
      const end = svgRest.indexOf("-->", 4);
      if (end < 0) {
        svgRest = "";
        break;
      }
      svgRest = svgRest.slice(end + 3).trimStart();
    }
    const safeSvg =
      /^<svg[\s>]/i.test(svgRest) &&
      !/<(?:script|foreignObject|iframe|object|embed|style)\b|<!DOCTYPE|<!ENTITY|\bon[a-z]+\s*=|javascript:|data:|url\s*\(/i.test(
        svg,
      ) &&
      !/\b(?:href|src)\s*=\s*["'](?!#)/i.test(svg);
    const real = s.sniffType(bytes) ?? (safeSvg ? "image/svg+xml" : null);
    if (
      !real ||
      (real !== "image/svg+xml" && !(s.IMAGE_TYPES as readonly string[]).includes(real))
    ) {
      return { ok: false as const, message: "Gebruik PNG, SVG, JPG of WebP." };
    }
    const key = `badges/custom/${crypto.randomUUID()}.${real === "image/svg+xml" ? "svg" : s.extFor(real)}`;
    if (!s.storageConfigured("internal")) {
      return {
        ok: false as const,
        message: "Opslag is niet ingesteld (S3_* variabelen ontbreken).",
      };
    }
    await s.putObject("internal", key, bytes, { contentType: real, publicRead: true });
    return { ok: true as const, url: s.publicUrl("internal", key) };
  },
};

const domainEvent: DomainEventPort = {
  async listIdentities(userId) {
    const { listIdentities } = await import("@/lib/identities.server");
    return listIdentities(userId);
  },
  async deliverPaymentInvoice(input) {
    const { deliverPaymentInvoice } = await import("@/lib/invoice-delivery.server");
    return deliverPaymentInvoice(input);
  },
  async fetchWebhookEvents(opts) {
    const { fetchWebhookEvents } = await import("@/lib/monitoring.server");
    return fetchWebhookEvents(opts);
  },
  async probeServices() {
    const { probeServices } = await import("@/lib/env-health.server");
    return probeServices();
  },
  async fetchRootClaims(filters) {
    const { fetchRootClaims } = await import("@/lib/subdomain-claims.server");
    return fetchRootClaims(filters);
  },
  async promoteClaim(userId) {
    const { promoteClaim } = await import("@/lib/subdomain-claims.server");
    await promoteClaim(userId);
  },
  async resendClaimMails(claimId) {
    const { resendClaimMails } = await import("@/lib/subdomain-claims.server");
    return resendClaimMails(claimId);
  },
  async revertAgentMutation(userId, logId) {
    const { revertAgentMutation, RevertError } = await import("@/lib/agent/chronos.server");
    try {
      const result = await revertAgentMutation(userId, logId);
      return { ok: true as const, ...result };
    } catch (error) {
      if (error instanceof RevertError) {
        return { ok: false as const, status: error.status, message: error.message };
      }
      throw error;
    }
  },
  async listRecoveryRequests(adminUserId) {
    const { listRecoveryRequests } = await import("@/lib/auth/quarantine.server");
    return listRecoveryRequests(adminUserId);
  },
  async approveRecoveryRequest(adminUserId, id, note) {
    const { approveRecoveryRequest } = await import("@/lib/auth/quarantine.server");
    const token = await approveRecoveryRequest(id, adminUserId, note);
    if (!token) return { ok: false as const };
    const { canonicalAppUrl } = await import("@/lib/app-url");
    return {
      ok: true as const,
      link: `${canonicalAppUrl().replace(/\/+$/, "")}/auth/recovery?token=${token}`,
    };
  },
  async denyRecoveryRequest(adminUserId, id, note) {
    const { denyRecoveryRequest } = await import("@/lib/auth/quarantine.server");
    return { ok: await denyRecoveryRequest(id, adminUserId, note) };
  },
};

registerAdminPorts({ sessionAuth, adminRepository, sealedVault, domainEvent });
