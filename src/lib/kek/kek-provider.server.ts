/**
 * KEK provider selection: one fail-closed switch between the two key-custody
 * worlds ROUT runs in (docs/security/OPENBAO-TRANSIT.md).
 *
 *   ROUT_KEK_PROVIDER unset | "env"          Vercel bridge. ROUT_VAULT_KEK /
 *                                            PSP_ENCRYPTION_KEY from the
 *                                            environment, byte-identical to
 *                                            the behaviour before this module.
 *   ROUT_KEK_PROVIDER "openbao-transit"      Phase 5. Envelope encryption via
 *                                            OpenBao Transit; the static KEK
 *                                            variables must be ABSENT.
 *
 * Fail-closed rules, all enforced before any key material moves:
 *   - an unknown provider value refuses every KEK operation;
 *   - transit mode with a static KEK still in the environment refuses
 *     (a half-finished migration must never silently fall back);
 *   - env mode with OPENBAO_ADDR set refuses (split-brain configuration);
 *   - admin mode (rout-admin) refuses every purpose in both modes: the
 *     vault KEK stays strictly out of the admin deployment, and its
 *     OpenBao policy holds no transit path at all. Passkey sign-in there
 *     needs no KEK and is unaffected.
 *
 * Legacy wraps (RVK1/RFK1, secretbox v1) open only in env mode and transit
 * wraps (RVK2/RFK2, ob2.) only in transit mode, so neither deployment can
 * be downgraded by planting the other format in the database.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { appMode } from "@/shared/lib/app-mode";
import { KekProviderError, TransitClient, type KekAuditSink, type TransitTransport } from "./transit-client.server";

export type KekPurpose = "vault-seed" | "profile-field" | "psp" | "support-credential";
export type KekProviderMode = "env" | "openbao-transit";

/** Fixed in code, never env-configurable: policy paths stay predictable. */
export const TRANSIT_KEY_NAMES: Record<KekPurpose, string> = {
  "vault-seed": "rout-vault-seed",
  "profile-field": "rout-profile-field",
  psp: "rout-psp",
  "support-credential": "rout-support-credential",
};

const enc = new TextEncoder();

/**
 * Non-secret 16-byte identifier stored in the kek_id columns for transit
 * wraps: it names the transit key without revealing anything about it, the
 * same role the HKDF-derived kekId plays for env wraps.
 */
export function transitKekId(mount: string, purpose: KekPurpose): Uint8Array {
  return sha256(enc.encode(`rout.openbao.transit.v1|${mount}|${TRANSIT_KEY_NAMES[purpose]}`)).slice(0, 16);
}

export type KekEnv = Record<string, string | undefined>;

export function kekProviderMode(env: KekEnv = process.env): KekProviderMode {
  const raw = env["ROUT_KEK_PROVIDER"]?.trim();
  if (!raw || raw === "env") return "env";
  if (raw === "openbao-transit") return "openbao-transit";
  throw new KekProviderError();
}

export type KekProvider = {
  readonly mode: KekProviderMode;
  readonly mount: string;
  /** Throws KekProviderError when this deployment may not use the purpose. */
  assertAllowed(purpose: KekPurpose): void;
  /** Config-presence check for feature gates; never proves reachability. */
  configured(purpose: KekPurpose): boolean;
  kekId(purpose: KekPurpose): Uint8Array;
  wrap(purpose: KekPurpose, context: Uint8Array, plaintext: Uint8Array): Promise<{ ciphertext: string; keyVersion: number }>;
  unwrap(purpose: KekPurpose, context: Uint8Array, ciphertext: string): Promise<Uint8Array>;
  rewrap(purpose: KekPurpose, context: Uint8Array, ciphertext: string): Promise<{ ciphertext: string; keyVersion: number }>;
};

function staticKekPresent(env: KekEnv): boolean {
  return Boolean(env["ROUT_VAULT_KEK"]?.trim() || env["PSP_ENCRYPTION_KEY"]?.trim());
}

let cachedClient: { key: string; client: TransitClient } | null = null;

export function kekProvider(
  env: KekEnv = process.env,
  deps: { transport?: TransitTransport; audit?: KekAuditSink; mode?: "public" | "admin" | "all" } = {},
): KekProvider {
  const mode = kekProviderMode(env);
  const mount = env["OPENBAO_TRANSIT_MOUNT"]?.trim() || "transit";
  const deploymentMode = deps.mode ?? appMode();

  const assertAllowed = (_purpose: KekPurpose): void => {
    if (deploymentMode === "admin") throw new KekProviderError();
    if (mode === "openbao-transit" && staticKekPresent(env)) throw new KekProviderError();
    if (mode === "env" && env["OPENBAO_ADDR"]?.trim()) throw new KekProviderError();
  };

  const client = (): TransitClient => {
    assertAllowed("vault-seed");
    if (mode !== "openbao-transit") throw new KekProviderError();
    const addr = env["OPENBAO_ADDR"]?.trim() ?? "";
    const roleIdFile = env["OPENBAO_ROLE_ID_FILE"]?.trim() ?? "";
    const secretIdFile = env["OPENBAO_SECRET_ID_FILE"]?.trim() ?? "";
    const caFile = env["OPENBAO_CA_FILE"]?.trim() || null;
    if (!addr || !roleIdFile || !secretIdFile) throw new KekProviderError();
    const cacheKey = [addr, mount, roleIdFile, secretIdFile, caFile ?? ""].join("|");
    if (!deps.transport && cachedClient?.key === cacheKey) return cachedClient.client;
    const created = new TransitClient({ addr, mount, roleIdFile, secretIdFile, caFile }, deps);
    if (!deps.transport) cachedClient = { key: cacheKey, client: created };
    return created;
  };

  return {
    mode,
    mount,
    assertAllowed,
    configured(purpose) {
      try {
        assertAllowed(purpose);
      } catch {
        return false;
      }
      if (mode === "openbao-transit") {
        return Boolean(env["OPENBAO_ADDR"]?.trim() && env["OPENBAO_ROLE_ID_FILE"]?.trim() && env["OPENBAO_SECRET_ID_FILE"]?.trim());
      }
      if (purpose === "psp") return (env["PSP_ENCRYPTION_KEY"] ?? "").length >= 32;
      return (env["ROUT_VAULT_KEK"] ?? "").length >= 32;
    },
    kekId(purpose) {
      return transitKekId(mount, purpose);
    },
    async wrap(purpose, context, plaintext) {
      assertAllowed(purpose);
      return client().encrypt(purpose, TRANSIT_KEY_NAMES[purpose], context, plaintext);
    },
    async unwrap(purpose, context, ciphertext) {
      assertAllowed(purpose);
      return client().decrypt(purpose, TRANSIT_KEY_NAMES[purpose], context, ciphertext);
    },
    async rewrap(purpose, context, ciphertext) {
      assertAllowed(purpose);
      return client().rewrap(purpose, TRANSIT_KEY_NAMES[purpose], context, ciphertext);
    },
  };
}
