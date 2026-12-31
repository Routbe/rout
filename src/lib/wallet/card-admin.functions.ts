/**
 * ROUT Card batches (admin) and member card activation (db/0246).
 * Admin calls need the admin role + 2FA (assertAdminRole) and are checked again
 * inside the vault functions. Key material never leaves the server.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, sealedVaultPort } from "@/shared/ports/admin-ports";

export const listCardBatchesFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    return sealedVaultPort().listSdmBatches(context.userId);
  });

export const createCardBatchFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ label: z.string().trim().min(1).max(80) }).strict().parse(d))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    // Fleet-key handling stays inside the vault adapter; only the batch id returns.
    return sealedVaultPort().createSdmBatch(context.userId, data.label);
  });

export const exportCardBatchFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ batchId: z.string().uuid(), stationId: z.string().uuid() }).strict().parse(d))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    const { getRequest, setResponseHeader } = await import("@tanstack/react-start/server");
    setResponseHeader("cache-control", "no-store");
    const { exportStationBundle } = sealedVaultPort();
    // The tap URL is the canonical public origin; the request origin only as a fallback.
    const configured = process.env["PUBLIC_ORIGIN"];
    let origin = new URL(getRequest().url).origin;
    try {
      if (configured) origin = new URL(configured).origin;
    } catch {
      /* malformed PUBLIC_ORIGIN: keep the request origin */
    }
    // HPKE sealing happens here on the server; only ciphertext crosses the wire.
    return exportStationBundle(context.userId, data.batchId, data.stationId, origin);
  });

export const listCardStationsFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    return sealedVaultPort().listSdmStations(context.userId);
  });

export const registerCardStationFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ label: z.string().trim().min(1).max(80), publicKey: z.string().min(64).max(600) }).strict().parse(d))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    const { registerSdmStation } = sealedVaultPort();
    try {
      return { ok: true as const, ...(await registerSdmStation(context.userId, data.label, data.publicKey)) };
    } catch {
      return { ok: false as const };
    }
  });

export const retireCardStationFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ stationId: z.string().uuid() }).strict().parse(d))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    const { retireSdmStation } = sealedVaultPort();
    return { ok: await retireSdmStation(context.userId, data.stationId) };
  });

const ManifestSchema = z
  .object({
    batchId: z.string().uuid(),
    cards: z
      .array(z.object({ uid: z.string().regex(/^[0-9A-Fa-f]{14}$/), activationCode: z.string().max(32).optional() }).strict())
      .min(1)
      .max(5000),
  })
  .strict();

export const importCardManifestFn = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => ManifestSchema.parse(d))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("@/lib/admin.server");
    await assertAdminRole(context.userId);
    // Batch/fleet resolution stays inside the vault adapter.
    const result = await sealedVaultPort().importSdmManifest(context.userId, data.batchId, data.cards);
    return result.ok ? { ok: true as const, imported: result.imported } : { ok: false as const, imported: 0 };
  });
