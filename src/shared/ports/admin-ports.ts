/**
 * Hexagonal ports between rout-admin and the rest of ROUT — ROUT / Delplanche.
 *
 * rout-admin code imports ONLY this module (plus rout-shared/rout-admin
 * modules) for everything that used to be a direct import of rout-os or
 * rout-web-public: session/auth, the privileged database, sealed/vault
 * material and domain operations. The implementations ("adapters") live on
 * the os side (src/lib/composition/) and are registered once by the
 * composition root (src/server.ts for server ports, src/router.tsx for
 * client ports). At the repo cut the adapters become IPC clients; the
 * admin side does not change.
 *
 * Fail-closed contract:
 * - A port that was never wired throws PortNotWiredError (503) at call
 *   time. There is no fallback implementation and no silent no-op.
 * - Every input crossing a port is parsed with a strict zod schema here,
 *   before the adapter sees it, even when the caller already validated.
 * - Every output is checked to be plain DTO data (null/string/boolean/
 *   finite number/array/plain object, plus Uint8Array for sealed bytes
 *   and Date for database timestamps). Functions, class instances, Maps
 *   and other live handles never cross the boundary; the two SQL-fragment
 *   strings that must cross are pinned to exact allowlisted values.
 * - Vault keys, session internals and privileged credentials stay inside
 *   the adapters. rout-admin holds none of them.
 */
import { createElement, type ComponentType } from "react";
import { createMiddleware } from "@tanstack/react-start";
import { z } from "zod";
import { createDbClient } from "@/shared/platform/db-builder";
import { querySchema } from "@/shared/platform/db-query-schema";
import type { QueryDescriptor, QueryResult, RpcDescriptor } from "@/shared/platform/db-types";

// ---------------------------------------------------------------- errors

export class PortNotWiredError extends Error {
  readonly statusCode = 503;
  constructor(port: string) {
    super(`admin_port_not_wired:${port}`);
    this.name = "PortNotWiredError";
  }
}

export class PortDtoError extends Error {
  readonly statusCode = 502;
  constructor(port: string, detail: string) {
    super(`admin_port_dto_invalid:${port}:${detail}`);
    this.name = "PortDtoError";
  }
}

// ---------------------------------------------------------------- DTOs

const idSchema = z.string().min(1).max(200);
const uuidSchema = z.string().uuid();

export type SessionUserDto = {
  id: string;
  email: string;
  emailConfirmedAt: string | null;
  userMetadata: Record<string, unknown>;
  appMetadata: Record<string, unknown>;
  createdAt: string;
  lastSignInAt: string | null;
};

export type AuthContextDto = {
  userId: string;
  user: SessionUserDto;
  claims: {
    sub: string;
    email: string;
    email_confirmed_at: string | null;
    email_verified: boolean;
  };
};

export type ClientAuthUserDto = {
  id: string;
  email: string;
  email_confirmed_at: string | null;
  user_metadata: Record<string, unknown>;
  app_metadata: Record<string, unknown>;
  created_at: string;
  last_sign_in_at: string | null;
};

export type SudoLabel =
  | "account_merge"
  | "recovery_vault"
  | "hardware_identity"
  | "oauth_secret_rotate"
  | "presence_key_rotate"
  | "ingest_token_rotate"
  | "workspace_key_rotate"
  | "document_sign"
  | "trust_evidence_review"
  | "mandate_declaration";

const sessionUserSchema = z.strictObject({
  id: idSchema,
  email: z.string().min(1).max(320),
  emailConfirmedAt: z.string().nullable(),
  userMetadata: z.record(z.string(), z.unknown()),
  appMetadata: z.record(z.string(), z.unknown()),
  createdAt: z.string(),
  lastSignInAt: z.string().nullable(),
});

const authContextSchema = z.strictObject({
  userId: idSchema,
  user: sessionUserSchema,
  claims: z.strictObject({
    sub: idSchema,
    email: z.string().min(1).max(320),
    email_confirmed_at: z.string().nullable(),
    email_verified: z.boolean(),
  }),
});

/** Deep plain-data check: the only shapes allowed to cross a port. */
export function assertPlainDto(value: unknown, port: string, path = "$"): void {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new PortDtoError(port, `${path}:non_finite_number`);
    return;
  }
  if (value instanceof Uint8Array || value instanceof Date) return;
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertPlainDto(v, port, `${path}[${i}]`));
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value) as unknown;
    if (proto !== Object.prototype && proto !== null) {
      throw new PortDtoError(port, `${path}:non_plain_object`);
    }
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === undefined) continue; // JSON drops undefined object fields
      assertPlainDto(v, port, `${path}.${k}`);
    }
    return;
  }
  throw new PortDtoError(port, `${path}:${typeof value}`);
}

function checked<T>(port: string, value: T): T {
  assertPlainDto(value, port);
  return value;
}

// ------------------------------------------------------- SessionAuthPort

export interface SessionAuthPort {
  /**
   * Resolves the session, establishes the request DB context and only
   * then invokes `next` with the auth DTO. Throws 401 when signed out.
   * The adapter owns the session bridge; admin never sees it.
   */
  runRequireAuth<T>(next: (ctx: AuthContextDto) => Promise<T>): Promise<T>;
  /** Sudo gate after requireAuth; yields only the opaque sudo session id. */
  runRequireSudo<T>(
    label: SudoLabel,
    userId: string,
    next: (ctx: { sudoJti: string }) => Promise<T>,
  ): Promise<T>;
  currentUser(): Promise<SessionUserDto | null>;
  memberTwoFactorEnabled(memberId: string): Promise<boolean>;
  claimBootstrapAdmin(userId: string, token: string): Promise<boolean>;
  configuredOwnerEmails(): Promise<string[]>;
}

export interface SessionAuthClientPort {
  useSession(): {
    user: ClientAuthUserDto | null;
    loading: boolean;
    signOut: () => Promise<void>;
  };
  useIsAdmin(): { isAdmin: boolean; checking: boolean };
  getSessionUser(): Promise<ClientAuthUserDto | null>;
  amIAdmin(): Promise<{ isAdmin: boolean; fullAdmin: boolean }>;
  LanguageToggle: ComponentType<{ className?: string }>;
  TwoFactorSetup: ComponentType<{ onEnabled: () => void }>;
}

// ---------------------------------------------------- AdminRepositoryPort

export type AdminAuthUserDto = {
  id: string;
  email: string;
  email_confirmed_at: string | null;
  created_at: string;
  last_sign_in_at: string | null;
  user_metadata: Record<string, unknown>;
  app_metadata: Record<string, unknown>;
};

export interface AdminRepositoryPort {
  /** Privileged descriptor execution (no policy layer; caller authorised). */
  execute(descriptor: QueryDescriptor): Promise<QueryResult>;
  executeRpc(descriptor: RpcDescriptor): Promise<QueryResult>;
  authAdminGetUserById(
    id: string,
  ): Promise<{ data: { user: AdminAuthUserDto | null }; error: { message: string } | null }>;
  authAdminListUsers(options?: {
    page?: number;
    perPage?: number;
  }): Promise<{ data: { users: AdminAuthUserDto[] }; error: { message: string } | null }>;
  authAdminUpdateUserById(
    id: string,
    attributes: {
      email?: string;
      password?: string;
      email_confirm?: boolean;
      user_metadata?: Record<string, unknown>;
      app_metadata?: Record<string, unknown>;
      ban_duration?: string;
    },
  ): Promise<{ data: { user: AdminAuthUserDto | null }; error: { message: string } | null }>;
}

/** Browser-side repository: same descriptor protocol, gateway-authorised. */
export interface AdminRepositoryClientPort {
  execute(descriptor: QueryDescriptor): Promise<QueryResult>;
  executeRpc(descriptor: RpcDescriptor): Promise<QueryResult>;
}

// ------------------------------------------------------- SealedVaultPort

export const PRIVATE_PROFILE_FIELDS = [
  "business_vat",
  "stripe_account_id",
  "payment_method",
  "moderation_reason",
  "moderated_by",
  "email",
  "forwarding_email",
  "legal_first_name",
  "legal_last_name",
  "last_city",
  "last_country",
] as const;
export type PrivateProfileField = (typeof PRIVATE_PROFILE_FIELDS)[number];
export type ProfileFieldValues = Partial<Record<PrivateProfileField, string | null>>;

export type AdminPrivateProfileDto = {
  id: string;
  email: string | null;
  forwarding_email: string | null;
  legal_first_name: string | null;
  legal_last_name: string | null;
  last_city: string | null;
  last_country: string | null;
  last_location_at: string | null;
};

/** The only two SQL sources the sealed adapter may hand back, verbatim. */
export const ADMIN_PRIVATE_PROFILES_SOURCES = [
  "(select * from public.rout_admin_profiles_private())",
  "(select id, email, forwarding_email, legal_first_name, legal_last_name, last_city, last_country, last_location_at from public.profiles)",
] as const;

export type JsonDto = string | number | boolean | null | JsonDto[] | { [key: string]: JsonDto };

export type SdmStationDto = {
  stationId: string;
  label: string;
  fingerprint: string;
  createdAt: string;
  retiredAt: string | null;
};

export type SdmBatchSummaryDto = {
  batchId: string;
  fleetId: string;
  label: string;
  createdAt: string;
  exportedAt: string | null;
  retiredAt: string | null;
  cards: number;
  activeCards: number;
};

export interface SealedVaultPort {
  readAdminPrivateProfiles(ids: string[]): Promise<AdminPrivateProfileDto[]>;
  adminPrivateProfilesText(): Promise<string>;
  readProfileFieldsByIds(
    ids: string[],
    fields: PrivateProfileField[],
  ): Promise<Record<string, Partial<Record<PrivateProfileField, string | null>>>>;
  openProfileRows(
    rows: Record<string, unknown>[],
    fields: PrivateProfileField[],
  ): Promise<Record<string, unknown>[]>;
  profileFieldPatch(
    profileId: string,
    values: ProfileFieldValues,
  ): Promise<Record<string, unknown>>;
  sealedSelectList(fields: PrivateProfileField[]): Promise<string>;
  // Trust evidence (sealed documents; opening happens adapter-side).
  adminTrustReviews(): Promise<JsonDto[] | null>;
  adminOpenTrustEvidence(
    id: string,
    sudoJti: string,
  ): Promise<{ mime: string; sha256: string; base64: string } | null>;
  adminDecideTrustEvidence(
    id: string,
    approve: boolean,
    code: string | null,
    sudoJti: string,
  ): Promise<{ result: string }>;
  // ROUT Card SDM vault. Fleet/batch key material never crosses.
  listSdmBatches(adminId: string): Promise<SdmBatchSummaryDto[]>;
  createSdmBatch(adminId: string, label: string): Promise<{ batchId: string }>;
  exportStationBundle(
    adminId: string,
    batchId: string,
    stationId: string,
    origin: string,
  ): Promise<Record<string, JsonDto>>;
  listSdmStations(adminId: string): Promise<SdmStationDto[]>;
  registerSdmStation(
    adminId: string,
    label: string,
    publicKey: string,
  ): Promise<{ stationId: string; fingerprint: string }>;
  retireSdmStation(adminId: string, stationId: string): Promise<boolean>;
  importSdmManifest(
    adminId: string,
    batchId: string,
    cards: { uid: string; activationCode?: string }[],
  ): Promise<{ ok: boolean; imported: number }>;
  // Badge image storage (transit envelope + object store adapter-side).
  uploadBadgeImage(
    base64: string,
  ): Promise<{ ok: true; url: string } | { ok: false; message: string }>;
}

// ------------------------------------------------------- DomainEventPort

export type IdentityRowDto = {
  id: string;
  provider: string;
  providerAccountId: string;
  email: string | null;
  displayName: string | null;
  avatarUrl: string | null;
  createdAt: string;
};

export type InvoiceDeliveryInputDto = {
  paymentId: string;
  userId: string;
  sequenceAt: string;
  lines: { label: string; amountCents: number }[];
  totalCents: number;
  paymentMethod: string;
  reference: string;
  template: "payment_succeeded" | "subscription_renewed";
  extraParams?: Record<string, unknown>;
};

export type WebhookEventRowDto = {
  id: string;
  source: string;
  kind: string | null;
  status: string;
  outcome: string | null;
  idempotency_key: string | null;
  attempts: number;
  error: string | null;
  payload: string | null;
  created_at: string;
  processed_at: string | null;
};

export type EnvHealthDto = {
  services: {
    key: "neon" | "brevo" | "stripe" | "stripe_webhook";
    label: string;
    ok: boolean;
    detail: string;
  }[];
  missingRequired: string[];
  missingOptional: string[];
};

export type ClaimRowDto = {
  id: string;
  userId: string;
  username: string | null;
  displayName: string | null;
  email: string | null;
  requestedSubdomain: string;
  adminMailStatus: string;
  userMailStatus: string;
  errorPayload: string | null;
  status: string;
  rootStatus: string | null;
  dnsPromotedAt: string | null;
  createdAt: string;
};

export type RecoveryRequestRowDto = {
  id: string;
  email: string;
  note: string | null;
  status: string;
  created_at: string;
  token_expires_at: string | null;
};

export interface DomainEventPort {
  listIdentities(userId: string): Promise<IdentityRowDto[]>;
  deliverPaymentInvoice(
    input: InvoiceDeliveryInputDto,
  ): Promise<{ invoiceNumber: string; attached: boolean; emailed: boolean }>;
  fetchWebhookEvents(opts: {
    limit?: number;
    status?: string | null;
    search?: string | null;
  }): Promise<WebhookEventRowDto[]>;
  probeServices(): Promise<EnvHealthDto>;
  fetchRootClaims(filters: {
    status?: "all" | "pending_dns" | "active" | "failed_mail";
    search?: string;
    limit?: number;
  }): Promise<ClaimRowDto[]>;
  promoteClaim(userId: string): Promise<void>;
  resendClaimMails(claimId: string): Promise<{ admin_email: string; user_email: string }>;
  revertAgentMutation(
    userId: string,
    logId: string,
  ): Promise<
    { ok: true; reverted: true; action: string } | { ok: false; status: number; message: string }
  >;
  // Passkey-less account recovery queue (admin decision events).
  listRecoveryRequests(adminUserId: string): Promise<RecoveryRequestRowDto[]>;
  approveRecoveryRequest(
    adminUserId: string,
    id: string,
    note: string | null,
  ): Promise<{ ok: true; link: string } | { ok: false }>;
  denyRecoveryRequest(
    adminUserId: string,
    id: string,
    note: string | null,
  ): Promise<{ ok: boolean }>;
}

export interface DomainClientPort {
  listShowcaseHandles(): Promise<string[]>;
  PhoneShowcase: ComponentType<{ lead?: string[] }>;
}

// ---------------------------------------------------------------- registry

export interface AdminPorts {
  sessionAuth: SessionAuthPort;
  adminRepository: AdminRepositoryPort;
  sealedVault: SealedVaultPort;
  domainEvent: DomainEventPort;
  sessionAuthClient: SessionAuthClientPort;
  adminRepositoryClient: AdminRepositoryClientPort;
  domainClient: DomainClientPort;
}

type Registry = Partial<AdminPorts>;
const registryKey = "__routAdminPorts" as const;

function registry(): Registry {
  const g = globalThis as unknown as Record<string, Registry | undefined>;
  g[registryKey] ??= {};
  return g[registryKey];
}

/**
 * Composition-root registration. Re-registering the same adapter object is
 * a no-op (HMR / double entry); registering a different one throws —
 * silently swapping a security boundary is never acceptable.
 */
export function registerAdminPorts(partial: Partial<AdminPorts>): void {
  const reg = registry();
  for (const [key, value] of Object.entries(partial) as [keyof AdminPorts, unknown][]) {
    if (value === undefined) continue;
    const existing = reg[key] as unknown;
    if (existing !== undefined && existing !== value) {
      throw new Error(`admin_port_already_wired:${key}`);
    }
    (reg as Record<string, unknown>)[key] = value;
  }
}

export function wiredAdminPorts(): string[] {
  return Object.keys(registry()).sort();
}

/** Test-only: production code must never unwire a port. */
export function resetAdminPortsForTests(): void {
  const g = globalThis as unknown as Record<string, Registry | undefined>;
  g[registryKey] = {};
}

function requirePort<K extends keyof AdminPorts>(key: K): AdminPorts[K] {
  const port = registry()[key];
  if (!port) throw new PortNotWiredError(key);
  return port;
}

// ------------------------------------------------------------ facades
// Admin code calls these; inputs are parsed and outputs DTO-checked here,
// so an adapter bug or a future IPC peer cannot smuggle live objects in.

export function sessionAuthPort(): SessionAuthPort {
  const port = requirePort("sessionAuth");
  return {
    async runRequireAuth(next) {
      return port.runRequireAuth(async (ctx) => {
        const parsed = authContextSchema.safeParse(ctx);
        if (!parsed.success) throw new PortDtoError("sessionAuth", "auth_context");
        if (
          parsed.data.userId !== parsed.data.user.id ||
          parsed.data.claims.sub !== parsed.data.userId
        ) {
          throw new PortDtoError("sessionAuth", "auth_context_subject_mismatch");
        }
        return next(parsed.data);
      });
    },
    async runRequireSudo(label, userId, next) {
      idSchema.parse(userId);
      return port.runRequireSudo(label, userId, async (ctx) => {
        const parsed = z.strictObject({ sudoJti: z.string().min(1).max(200) }).safeParse(ctx);
        if (!parsed.success) throw new PortDtoError("sessionAuth", "sudo_context");
        return next(parsed.data);
      });
    },
    async currentUser() {
      const user = await port.currentUser();
      if (user === null) return null;
      const parsed = sessionUserSchema.safeParse(user);
      if (!parsed.success) throw new PortDtoError("sessionAuth", "current_user");
      return parsed.data;
    },
    async memberTwoFactorEnabled(memberId) {
      return z.boolean().parse(await port.memberTwoFactorEnabled(idSchema.parse(memberId)));
    },
    async claimBootstrapAdmin(userId, token) {
      return z
        .boolean()
        .parse(
          await port.claimBootstrapAdmin(
            idSchema.parse(userId),
            z.string().min(1).max(500).parse(token),
          ),
        );
    },
    async configuredOwnerEmails() {
      return z
        .array(z.string().email().max(320))
        .max(20)
        .parse(await port.configuredOwnerEmails());
    },
  };
}

/** Server-function middleware for admin handlers, backed by SessionAuthPort. */
export const requireAuth = createMiddleware({ type: "function" }).server(async ({ next }) => {
  return sessionAuthPort().runRequireAuth((ctx) => next({ context: ctx }));
});

export function requireSudo(label: SudoLabel) {
  return createMiddleware({ type: "function" })
    .middleware([requireAuth])
    .server(async ({ next, context }) => {
      return sessionAuthPort().runRequireSudo(label, context.userId, (ctx) =>
        next({ context: ctx }),
      );
    });
}

const rpcSchema = z.strictObject({
  fn: z
    .string()
    .regex(/^[A-Za-z_][A-Za-z0-9_]*$/)
    .max(100),
  args: z.record(z.string(), z.unknown()),
  rowMode: z.enum(["single", "maybe"]).optional(),
});

function validateQueryResult(port: string, result: QueryResult): QueryResult {
  const parsed = z
    .strictObject({
      data: z.unknown(),
      error: z
        .strictObject({
          message: z.string(),
          code: z.string().optional(),
          details: z.string().optional(),
        })
        .nullable(),
      count: z.number().nullable(),
      status: z.number().int(),
    })
    .safeParse(result);
  if (!parsed.success) throw new PortDtoError(port, "query_result");
  assertPlainDto(result.data, port, "$.data");
  return result;
}

function repositoryClient(portName: "adminRepository" | "adminRepositoryClient") {
  return createDbClient(
    async (descriptor) => {
      const parsed = querySchema.parse(descriptor) as QueryDescriptor;
      return validateQueryResult(portName, await requirePort(portName).execute(parsed));
    },
    async (descriptor) => {
      const parsed = rpcSchema.parse(descriptor) as RpcDescriptor;
      return validateQueryResult(portName, await requirePort(portName).executeRpc(parsed));
    },
  );
}

/**
 * Privileged repository with the exact builder + auth.admin surface admin
 * code used on dbAdmin, executed behind AdminRepositoryPort.
 */
export function adminRepository() {
  const client = repositoryClient("adminRepository");
  return {
    ...client,
    auth: {
      admin: {
        async getUserById(id: string) {
          return checked(
            "adminRepository",
            await requirePort("adminRepository").authAdminGetUserById(idSchema.parse(id)),
          );
        },
        async listUsers(options?: { page?: number; perPage?: number }) {
          const parsed = z
            .strictObject({
              page: z.number().int().min(1).max(10000).optional(),
              perPage: z.number().int().min(1).max(1000).optional(),
            })
            .optional()
            .parse(options);
          return checked(
            "adminRepository",
            await requirePort("adminRepository").authAdminListUsers(parsed),
          );
        },
        async updateUserById(
          id: string,
          attributes: Parameters<AdminRepositoryPort["authAdminUpdateUserById"]>[1],
        ) {
          const parsed = z
            .strictObject({
              email: z.string().email().max(320).optional(),
              password: z.string().max(500).optional(),
              email_confirm: z.boolean().optional(),
              user_metadata: z.record(z.string(), z.unknown()).optional(),
              app_metadata: z.record(z.string(), z.unknown()).optional(),
              ban_duration: z.string().max(50).optional(),
            })
            .parse(attributes);
          return checked(
            "adminRepository",
            await requirePort("adminRepository").authAdminUpdateUserById(
              idSchema.parse(id),
              parsed,
            ),
          );
        },
      },
    },
  };
}

/** Browser repository (gateway-authorised) for admin client components. */
export function adminClientDb() {
  return repositoryClient("adminRepositoryClient");
}

const fieldSchema = z.enum(PRIVATE_PROFILE_FIELDS);
const fieldsSchema = z.array(fieldSchema).min(1).max(PRIVATE_PROFILE_FIELDS.length);
const idsSchema = z.array(idSchema).max(1000);

export function sealedVaultPort(): SealedVaultPort {
  const port = requirePort("sealedVault");
  return {
    async readAdminPrivateProfiles(ids) {
      return checked("sealedVault", await port.readAdminPrivateProfiles(idsSchema.parse(ids)));
    },
    async adminPrivateProfilesText() {
      const text = await port.adminPrivateProfilesText();
      if (!(ADMIN_PRIVATE_PROFILES_SOURCES as readonly string[]).includes(text)) {
        throw new PortDtoError("sealedVault", "private_profiles_source_not_allowlisted");
      }
      return text;
    },
    async readProfileFieldsByIds(ids, fields) {
      return checked(
        "sealedVault",
        await port.readProfileFieldsByIds(idsSchema.parse(ids), fieldsSchema.parse(fields)),
      );
    },
    async openProfileRows(rows, fields) {
      assertPlainDto(rows, "sealedVault", "$.rows");
      return checked("sealedVault", await port.openProfileRows(rows, fieldsSchema.parse(fields)));
    },
    async profileFieldPatch(profileId, values) {
      const parsed = z
        .record(fieldSchema, z.string().max(10000).nullable())
        .parse(values) as ProfileFieldValues;
      return checked(
        "sealedVault",
        await port.profileFieldPatch(idSchema.parse(profileId), parsed),
      );
    },
    async sealedSelectList(fields) {
      const parsed = fieldsSchema.parse(fields);
      const text = await port.sealedSelectList(parsed);
      // Exact reconstruction: empty before sealing is live, otherwise only
      // the requested sealed columns, in order, nothing else.
      const expected = ["", parsed.map((f) => `, ${f}_sealed`).join("")];
      if (!expected.includes(text)) {
        throw new PortDtoError("sealedVault", "sealed_select_list_not_allowlisted");
      }
      return text;
    },
    async adminTrustReviews() {
      return checked("sealedVault", await port.adminTrustReviews());
    },
    async adminOpenTrustEvidence(id, sudoJti) {
      return checked(
        "sealedVault",
        await port.adminOpenTrustEvidence(
          uuidSchema.parse(id),
          z.string().min(1).max(200).parse(sudoJti),
        ),
      );
    },
    async adminDecideTrustEvidence(id, approve, code, sudoJti) {
      return checked(
        "sealedVault",
        await port.adminDecideTrustEvidence(
          uuidSchema.parse(id),
          z.boolean().parse(approve),
          z.enum(["insufficient", "mismatch", "unreadable"]).nullable().parse(code),
          z.string().min(1).max(200).parse(sudoJti),
        ),
      );
    },
    async listSdmBatches(adminId) {
      return checked("sealedVault", await port.listSdmBatches(idSchema.parse(adminId)));
    },
    async createSdmBatch(adminId, label) {
      return checked(
        "sealedVault",
        await port.createSdmBatch(
          idSchema.parse(adminId),
          z.string().trim().min(1).max(80).parse(label),
        ),
      );
    },
    async exportStationBundle(adminId, batchId, stationId, origin) {
      return checked(
        "sealedVault",
        await port.exportStationBundle(
          idSchema.parse(adminId),
          uuidSchema.parse(batchId),
          uuidSchema.parse(stationId),
          z.string().url().max(300).parse(origin),
        ),
      );
    },
    async listSdmStations(adminId) {
      return checked("sealedVault", await port.listSdmStations(idSchema.parse(adminId)));
    },
    async registerSdmStation(adminId, label, publicKey) {
      return checked(
        "sealedVault",
        await port.registerSdmStation(
          idSchema.parse(adminId),
          z.string().trim().min(1).max(80).parse(label),
          z.string().min(64).max(600).parse(publicKey),
        ),
      );
    },
    async retireSdmStation(adminId, stationId) {
      return z
        .boolean()
        .parse(await port.retireSdmStation(idSchema.parse(adminId), uuidSchema.parse(stationId)));
    },
    async importSdmManifest(adminId, batchId, cards) {
      const parsed = z
        .array(
          z.strictObject({
            uid: z.string().regex(/^[0-9A-Fa-f]{14}$/),
            activationCode: z.string().max(32).optional(),
          }),
        )
        .min(1)
        .max(5000)
        .parse(cards);
      return checked(
        "sealedVault",
        await port.importSdmManifest(idSchema.parse(adminId), uuidSchema.parse(batchId), parsed),
      );
    },
    async uploadBadgeImage(base64) {
      return checked(
        "sealedVault",
        await port.uploadBadgeImage(z.string().min(16).max(2_800_000).parse(base64)),
      );
    },
  };
}

export function domainEventPort(): DomainEventPort {
  const port = requirePort("domainEvent");
  return {
    async listIdentities(userId) {
      return checked("domainEvent", await port.listIdentities(idSchema.parse(userId)));
    },
    async deliverPaymentInvoice(input) {
      const parsed = z
        .strictObject({
          paymentId: idSchema,
          userId: idSchema,
          sequenceAt: z.string().min(1).max(100),
          lines: z
            .array(
              z.strictObject({
                label: z.string().min(1).max(300),
                amountCents: z.number().int().min(0).max(100_000_000),
              }),
            )
            .min(1)
            .max(50),
          totalCents: z.number().int().min(0).max(100_000_000),
          paymentMethod: z.string().min(1).max(100),
          reference: z.string().max(300),
          template: z.enum(["payment_succeeded", "subscription_renewed"]),
          extraParams: z.record(z.string(), z.unknown()).optional(),
        })
        .parse(input);
      return checked("domainEvent", await port.deliverPaymentInvoice(parsed));
    },
    async fetchWebhookEvents(opts) {
      const parsed = z
        .strictObject({
          limit: z.number().int().min(1).max(500).optional(),
          status: z.string().max(100).nullable().optional(),
          search: z.string().max(200).nullable().optional(),
        })
        .parse(opts);
      return checked("domainEvent", await port.fetchWebhookEvents(parsed));
    },
    async probeServices() {
      return checked("domainEvent", await port.probeServices());
    },
    async fetchRootClaims(filters) {
      const parsed = z
        .strictObject({
          status: z.enum(["all", "pending_dns", "active", "failed_mail"]).optional(),
          search: z.string().max(200).optional(),
          limit: z.number().int().min(1).max(500).optional(),
        })
        .parse(filters);
      return checked("domainEvent", await port.fetchRootClaims(parsed));
    },
    async promoteClaim(userId) {
      await port.promoteClaim(idSchema.parse(userId));
    },
    async resendClaimMails(claimId) {
      return checked("domainEvent", await port.resendClaimMails(uuidSchema.parse(claimId)));
    },
    async revertAgentMutation(userId, logId) {
      return checked(
        "domainEvent",
        await port.revertAgentMutation(idSchema.parse(userId), uuidSchema.parse(logId)),
      );
    },
    async listRecoveryRequests(adminUserId) {
      return checked("domainEvent", await port.listRecoveryRequests(idSchema.parse(adminUserId)));
    },
    async approveRecoveryRequest(adminUserId, id, note) {
      return checked(
        "domainEvent",
        await port.approveRecoveryRequest(
          idSchema.parse(adminUserId),
          uuidSchema.parse(id),
          z.string().trim().max(1000).nullable().parse(note),
        ),
      );
    },
    async denyRecoveryRequest(adminUserId, id, note) {
      return checked(
        "domainEvent",
        await port.denyRecoveryRequest(
          idSchema.parse(adminUserId),
          uuidSchema.parse(id),
          z.string().trim().max(1000).nullable().parse(note),
        ),
      );
    },
  };
}

// ------------------------------------------------------------ client side

export function sessionAuthClientPort(): SessionAuthClientPort {
  return requirePort("sessionAuthClient");
}

export function domainClientPort(): DomainClientPort {
  return requirePort("domainClient");
}

/** Admin session hook; the adapter hook runs unconditionally. */
export function useAdminSession() {
  return sessionAuthClientPort().useSession();
}

export function useAdminIsAdmin() {
  return sessionAuthClientPort().useIsAdmin();
}

export function AdminLanguageToggle(props: { className?: string }) {
  return createElement(sessionAuthClientPort().LanguageToggle, props);
}

export function AdminTwoFactorSetup(props: { onEnabled: () => void }) {
  return createElement(sessionAuthClientPort().TwoFactorSetup, props);
}

export function AdminPhoneShowcase(props: { lead?: string[] }) {
  return createElement(domainClientPort().PhoneShowcase, props);
}
