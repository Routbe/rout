/**
 * Server vault for vtk_ and sdm_ (the kinds whose key holder is the server).
 *
 * Sealing: plaintext -> RVE1 envelope for the active server recipient key ->
 * vault_enclave via the port -> a database-minted opaque reference.
 * Opening: envelope (from the port) -> the recipient key's wrapped seed (db/0222)
 * -> unwrap under the KEK provider -> RVE1 open -> plaintext.
 *
 * Two wrap formats, one per key-custody world (docs/security/OPENBAO-TRANSIT.md):
 * RVK1 AES-256-GCM under ROUT_VAULT_KEK (Vercel bridge, env provider) and RVK2
 * OpenBao Transit (Phase 5). Each opens only in its own provider mode, and
 * neither opens in admin mode: the vault KEK stays strictly out of rout-admin.
 * The env KEK is read per call and disposed afterwards; the unwrapped seed
 * exists only inside the callback. A key whose wrap does not authenticate, or
 * whose seed does not reproduce its key id, is never used: sealing and opening
 * then fail closed with VaultDeniedError. The caller owns (and must wipe)
 * plaintext it passes in or gets back.
 */
import { envelopeKeyId, generateRecipientKeys, keyId, openEnvelope, publicKeyOf, sealEnvelope } from "@/lib/crypto-enclave/pqc-envelope";
import { kekProvider, type KekProvider } from "@/lib/kek/kek-provider.server";
import { decodeTransitWrap, encodeTransitWrap, isTransitWrap, sameBytes } from "@/lib/kek/wrap-format";
import { deriveVaultKek, type VaultKek } from "./server-kek";
import type { OpaqueToken } from "./token-boundary";
import { vaultContext } from "./vault-context";
import { readVaultEnvelope, VaultDeniedError, vaultPort, type IVaultPort, type VaultCaller, type WrappedServerKey } from "./vault-port.server";

export type ServerTokenKind = "vtk" | "sdm";

export class VaultKekMissingError extends Error {
  constructor() {
    super("vault_kek_missing");
    this.name = "VaultKekMissingError";
  }
}

/** Reads ROUT_VAULT_KEK at call time (never at module scope). Env provider only. */
export function vaultKekFromEnv(): VaultKek {
  kekProvider().assertAllowed("vault-seed");
  if (kekProvider().mode !== "env") throw new VaultKekMissingError();
  const secret = process.env["ROUT_VAULT_KEK"];
  if (!secret) throw new VaultKekMissingError();
  return deriveVaultKek(secret);
}

export type ServerVaultDeps = { port?: IVaultPort; kek?: VaultKek; provider?: KekProvider };

const SEED_CONTEXT_LABEL = new TextEncoder().encode("rout.vault.server-seed.v2");

function seedContext(kid: Uint8Array): Uint8Array {
  const out = new Uint8Array(SEED_CONTEXT_LABEL.length + kid.length);
  out.set(SEED_CONTEXT_LABEL);
  out.set(kid, SEED_CONTEXT_LABEL.length);
  return out;
}

/**
 * Fail fast exactly as before this provider existed: a missing or malformed
 * env KEK (or any KEK use in admin mode) refuses before the database is
 * touched, so rout-admin sign-in paths never learn to depend on a KEK.
 */
function assertKekUsable(deps: ServerVaultDeps): void {
  const provider = deps.provider ?? kekProvider();
  provider.assertAllowed("vault-seed");
  if (provider.mode === "env" && !deps.kek) vaultKekFromEnv().dispose();
}

/** Wraps a fresh seed in the active provider's format. */
async function wrapSeed(deps: ServerVaultDeps, kid: Uint8Array, seed: Uint8Array): Promise<{ wrappedSeed: Uint8Array; kekId: Uint8Array }> {
  const provider = deps.provider ?? kekProvider();
  provider.assertAllowed("vault-seed");
  if (provider.mode === "openbao-transit") {
    const { ciphertext } = await provider.wrap("vault-seed", seedContext(kid), seed);
    const kekId = provider.kekId("vault-seed");
    return { wrappedSeed: encodeTransitWrap("RVK2", kekId, ciphertext), kekId };
  }
  const kek = deps.kek ?? vaultKekFromEnv();
  try {
    return { wrappedSeed: kek.wrap(kid, seed), kekId: kek.kekId.slice() };
  } finally {
    if (!deps.kek) kek.dispose();
  }
}

/** Unwraps a stored seed; each format opens only in its own provider mode. */
async function unwrapSeed(deps: ServerVaultDeps, key: WrappedServerKey): Promise<Uint8Array> {
  const provider = deps.provider ?? kekProvider();
  provider.assertAllowed("vault-seed");
  if (isTransitWrap(key.wrappedSeed, "RVK2")) {
    if (provider.mode !== "openbao-transit") throw new VaultDeniedError();
    const decoded = decodeTransitWrap(key.wrappedSeed, "RVK2");
    if (!sameBytes(decoded.kekId, provider.kekId("vault-seed")) || !sameBytes(decoded.kekId, key.kekId)) {
      throw new VaultDeniedError();
    }
    const seed = await provider.unwrap("vault-seed", seedContext(key.kid), decoded.ciphertext);
    if (seed.length !== 32) {
      seed.fill(0);
      throw new VaultDeniedError();
    }
    return seed;
  }
  if (provider.mode !== "env") throw new VaultDeniedError();
  const kek = deps.kek ?? vaultKekFromEnv();
  try {
    return kek.unwrap(key.kid, key.wrappedSeed);
  } finally {
    if (!deps.kek) kek.dispose();
  }
}

/** Unwraps a stored key and checks it is genuine; the seed is wiped before returning. */
async function withServerSeed<T>(deps: ServerVaultDeps, key: WrappedServerKey, use: (seed: Uint8Array) => T): Promise<T> {
  let seed: Uint8Array | undefined;
  let derived: Uint8Array | undefined;
  try {
    seed = await unwrapSeed(deps, key);
    derived = publicKeyOf(seed);
    if (!sameBytes(keyId(derived), key.kid) || !sameBytes(derived, key.publicKey)) throw new VaultDeniedError();
    return use(seed);
  } catch (error) {
    throw error instanceof VaultDeniedError || error instanceof VaultKekMissingError ? error : new VaultDeniedError();
  } finally {
    seed?.fill(0);
    derived?.fill(0);
  }
}

/** The verified public key that new envelopes are sealed to; creates the first one. */
async function activeRecipient(port: IVaultPort, caller: VaultCaller, deps: ServerVaultDeps): Promise<Uint8Array> {
  let key = await port.activeServerKey(caller);
  if (!key) {
    const fresh = generateRecipientKeys("server_vault");
    try {
      const wrapped = await wrapSeed(deps, fresh.kid, fresh.secretKey);
      const candidate = { kid: fresh.kid, publicKey: fresh.publicKey, ...wrapped };
      key = (await port.registerServerKey(caller, candidate)) ? candidate : await port.activeServerKey(caller);
    } finally {
      fresh.secretKey.fill(0);
    }
    if (!key) throw new VaultDeniedError();
  }
  const verified = key;
  await withServerSeed(deps, verified, () => undefined);
  return verified.publicKey;
}

/** Seals `plaintext` for the server vault and stores it; returns the opaque reference. */
export async function sealServerToken<K extends ServerTokenKind>(
  userId: string,
  kind: K,
  purpose: string,
  plaintext: Uint8Array,
  deps: ServerVaultDeps = {},
): Promise<OpaqueToken<K>> {
  assertKekUsable(deps);
  const port = deps.port ?? vaultPort();
  const caller = { userId };
  const context = vaultContext(userId, kind, purpose);
  const recipientPublicKey = await activeRecipient(port, caller, deps);
  const envelope = sealEnvelope({ kind, holder: "server_vault", recipientPublicKey, plaintext, context });
  return await port.storeToken(caller, kind, envelope);
}

/** Opens an envelope the vault returned for this member. The plaintext is the caller's to wipe. */
export async function openWithServerKey(
  userId: string,
  kind: ServerTokenKind,
  purpose: string,
  envelope: Uint8Array,
  deps: ServerVaultDeps = {},
): Promise<Uint8Array> {
  assertKekUsable(deps);
  const port = deps.port ?? vaultPort();
  try {
    const context = vaultContext(userId, kind, purpose);
    const key = await port.serverKey({ userId }, envelopeKeyId(envelope));
    if (!key) throw new VaultDeniedError();
    return await withServerSeed(deps, key, (secretKey) =>
      openEnvelope({ envelope, expectedKind: kind, holder: "server_vault", secretKey, context }),
    );
  } catch (error) {
    throw error instanceof VaultDeniedError || error instanceof VaultKekMissingError ? error : new VaultDeniedError();
  }
}

/** Reads and opens a vtk_ token: needs the member's fresh passkey step-up (spent once). */
export async function openServerToken(userId: string, ref: OpaqueToken<"vtk">, purpose: string): Promise<Uint8Array> {
  const { envelope } = await readVaultEnvelope(userId, ref);
  return openWithServerKey(userId, "vtk", purpose, envelope);
}

// ---------------------------------------------------------------- OPAQUE setup (opk)

/** Fixed context: there is exactly one purpose for an opk envelope. */
export const PAKE_SETUP_CONTEXT = "rout.pake.setup.v1";
const SETUP_KID_LABEL = new TextEncoder().encode("rout.pake.setup-kid");

/** Same derivation as the db/0270 check: SHA-256(label || envelope)[0..16). */
export async function pakeSetupKid(envelope: Uint8Array): Promise<Uint8Array> {
  const { sha256 } = await import("@noble/hashes/sha2.js");
  const input = new Uint8Array(SETUP_KID_LABEL.length + envelope.length);
  input.set(SETUP_KID_LABEL);
  input.set(envelope, SETUP_KID_LABEL.length);
  return sha256(input).slice(0, 16);
}

/** Seals a fresh OPAQUE server setup for the server vault (caller registers the first server key if needed). */
export async function sealPakeSetup(
  caller: VaultCaller,
  setup: Uint8Array,
  deps: ServerVaultDeps = {},
): Promise<{ kid: Uint8Array; envelope: Uint8Array }> {
  assertKekUsable(deps);
  const port = deps.port ?? vaultPort();
  const recipientPublicKey = await activeRecipient(port, caller, deps);
  const envelope = sealEnvelope({ kind: "opk", holder: "server_vault", recipientPublicKey, plaintext: setup, context: PAKE_SETUP_CONTEXT });
  return { kid: await pakeSetupKid(envelope), envelope };
}

/** Opens the OPAQUE setup. Needs the KEK provider: a database dump alone never opens it. */
export async function openPakeSetup(envelope: Uint8Array, deps: ServerVaultDeps = {}): Promise<Uint8Array> {
  assertKekUsable(deps);
  const port = deps.port ?? vaultPort();
  try {
    const key = await port.systemServerKey(envelopeKeyId(envelope));
    if (!key) throw new VaultDeniedError();
    return await withServerSeed(deps, key, (secretKey) =>
      openEnvelope({ envelope, expectedKind: "opk", holder: "server_vault", secretKey, context: PAKE_SETUP_CONTEXT }),
    );
  } catch (error) {
    throw error instanceof VaultDeniedError || error instanceof VaultKekMissingError ? error : new VaultDeniedError();
  }
}

// ---------------------------------------------------------------- passkey attestation (pak, Stap 5)

/** Binds the envelope to one credential: moved to another passkey row, it no longer opens. */
export function passkeyAttestationContext(credentialId: string): string {
  if (!/^[A-Za-z0-9_-]{16,1366}$/.test(credentialId)) throw new VaultDeniedError();
  return `rout.passkey.attestation.v1|${credentialId}`;
}

/** Seals the full attestation verdict for the server vault (RVE1 kind pak, holder server vault). */
export async function sealPasskeyAttestation(
  caller: VaultCaller,
  credentialId: string,
  plaintext: Uint8Array,
  deps: ServerVaultDeps = {},
): Promise<Uint8Array> {
  assertKekUsable(deps);
  const port = deps.port ?? vaultPort();
  const recipientPublicKey = await activeRecipient(port, caller, deps);
  return sealEnvelope({ kind: "pak", holder: "server_vault", recipientPublicKey, plaintext, context: passkeyAttestationContext(credentialId) });
}

/** Opens a pak envelope (audit tooling on the public deployment only; never rout-admin); needs the KEK provider. */
export async function openPasskeyAttestation(
  credentialId: string,
  envelope: Uint8Array,
  deps: ServerVaultDeps = {},
): Promise<Uint8Array> {
  assertKekUsable(deps);
  const port = deps.port ?? vaultPort();
  try {
    const key = await port.systemServerKey(envelopeKeyId(envelope));
    if (!key) throw new VaultDeniedError();
    return await withServerSeed(deps, key, (secretKey) =>
      openEnvelope({ envelope, expectedKind: "pak", holder: "server_vault", secretKey, context: passkeyAttestationContext(credentialId) }),
    );
  } catch (error) {
    throw error instanceof VaultDeniedError || error instanceof VaultKekMissingError ? error : new VaultDeniedError();
  }
}
