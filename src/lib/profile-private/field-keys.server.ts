/**
 * Server side of the A1 key ring: reads the wrapped key versions through the db/0287
 * definers, unwraps them under the KEK provider (env RFK1 on the Vercel bridge,
 * OpenBao Transit RFK2 in Phase 5; docs/security/OPENBAO-TRANSIT.md) and wipes
 * every key when the callback returns. The first version is created on first use;
 * later versions (rotation) are an owner operation (scripts/a1-field-keys.ts),
 * never done by the app role. Each wrap format opens only in its own provider
 * mode, and no purpose opens in admin mode.
 */
import { randomBytes } from "@noble/hashes/utils.js";
import { kekProvider, type KekProvider } from "@/lib/kek/kek-provider.server";
import { decodeTransitWrap, encodeTransitWrap, isTransitWrap, sameBytes } from "@/lib/kek/wrap-format";
import { sql, withDbContext } from "@/shared/platform/neon";
import {
  deriveFieldKek,
  FieldKeyError,
  fieldKeyContext,
  generateFieldKey,
  openFieldKeyring,
  type FieldKeyring,
  type StoredFieldKey,
} from "./field-keys";

export { fieldKeyContext };

export class FieldKekMissingError extends Error {
  constructor() {
    super("profile_field_kek_missing");
    this.name = "FieldKekMissingError";
  }
}

type KeyRow = { version: number; kid: Uint8Array; wrapped_key: Uint8Array; kek_id: Uint8Array; active: boolean };

const toStored = (r: KeyRow): StoredFieldKey => ({
  version: Number(r.version),
  kid: new Uint8Array(r.kid),
  wrapped: new Uint8Array(r.wrapped_key),
  kekId: new Uint8Array(r.kek_id),
  active: r.active === true,
});

async function readStored(): Promise<StoredFieldKey[]> {
  const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`select version, kid, wrapped_key, kek_id, active from public.rout_profile_field_keys()`)) as KeyRow[]; // db/0323
  return rows.map(toStored);
}

async function unwrapStored(provider: KekProvider, stored: StoredFieldKey): Promise<Uint8Array> {
  if (isTransitWrap(stored.wrapped, "RFK2")) {
    if (provider.mode !== "openbao-transit") throw new FieldKeyError();
    const decoded = decodeTransitWrap(stored.wrapped, "RFK2");
    if (!sameBytes(decoded.kekId, provider.kekId("profile-field")) || !sameBytes(decoded.kekId, stored.kekId)) {
      throw new FieldKeyError();
    }
    const key = await provider.unwrap("profile-field", fieldKeyContext(stored.version, stored.kid), decoded.ciphertext);
    if (key.length !== 32) {
      key.fill(0);
      throw new FieldKeyError();
    }
    return key;
  }
  if (provider.mode !== "env") throw new FieldKeyError();
  const secret = process.env["ROUT_VAULT_KEK"];
  if (!secret) throw new FieldKekMissingError();
  const kek = deriveFieldKek(secret);
  try {
    if (!sameBytes(stored.kekId, kek.kekId)) throw new FieldKeyError();
    return kek.unwrap(stored.version, stored.kid, stored.wrapped);
  } finally {
    kek.dispose();
  }
}

/** Async ring opener for the transit provider; same invariants as openFieldKeyring. */
export async function openFieldKeyringWithProvider(provider: KekProvider, stored: readonly StoredFieldKey[]): Promise<FieldKeyring> {
  provider.assertAllowed("profile-field");
  if (provider.mode === "env") {
    const secret = process.env["ROUT_VAULT_KEK"];
    if (!secret) throw new FieldKekMissingError();
    const kek = deriveFieldKek(secret);
    try {
      return openFieldKeyring(kek, stored);
    } finally {
      kek.dispose();
    }
  }
  const keys = new Map<number, Uint8Array>();
  const wipe = () => {
    for (const k of keys.values()) k.fill(0);
    keys.clear();
  };
  try {
    const active = stored.filter((s) => s.active);
    if (stored.length === 0 || active.length !== 1) throw new FieldKeyError();
    for (const s of stored) {
      if (!Number.isInteger(s.version) || s.version < 1 || s.version > 255 || keys.has(s.version)) throw new FieldKeyError();
      keys.set(s.version, await unwrapStored(provider, s));
    }
    const versions = [...keys.keys()].sort((a, b) => b - a);
    const activeVersion = active[0]!.version;
    if (activeVersion !== versions[0]) throw new FieldKeyError();
    let disposed = false;
    return {
      activeVersion,
      versions,
      key(version) {
        const k = keys.get(version);
        if (disposed || !k) throw new FieldKeyError();
        return k;
      },
      dispose() {
        disposed = true;
        wipe();
      },
    };
  } catch (error) {
    wipe();
    throw error instanceof FieldKekMissingError ? error : new FieldKeyError();
  }
}

/**
 * Runs `use` with the opened key ring. With `create`, a database without any key gets version 1
 * (registered through the definer, which only ever accepts a first key); without it, `use` gets
 * null so readers of legacy rows keep working before the first sealed write.
 */
export async function withProfileFieldKeys<T>(
  use: (ring: FieldKeyring | null) => T | Promise<T>,
  opts: { create?: boolean; provider?: KekProvider } = {},
): Promise<T> {
  const provider = opts.provider ?? kekProvider();
  provider.assertAllowed("profile-field");
  if (provider.mode === "env" && !process.env["ROUT_VAULT_KEK"]) throw new FieldKekMissingError();
  let ring: FieldKeyring | null = null;
  try {
    let stored = await readStored();
    if (stored.length === 0 && opts.create) {
      if (provider.mode === "openbao-transit") {
        const key = randomBytes(32);
        const kid = randomBytes(16);
        try {
          const { ciphertext } = await provider.wrap("profile-field", fieldKeyContext(1, kid), key);
          const kekId = provider.kekId("profile-field");
          const wrapped = encodeTransitWrap("RFK2", kekId, ciphertext);
          await sql`select public.rout_profile_field_key_register(${kid}, ${wrapped}, ${kekId})`;
        } finally {
          key.fill(0);
        }
      } else {
        const kek = deriveFieldKek(process.env["ROUT_VAULT_KEK"]!);
        try {
          const fresh = generateFieldKey(kek, 1);
          fresh.key.fill(0);
          const s = fresh.stored;
          await sql`select public.rout_profile_field_key_register(${s.kid}, ${s.wrapped}, ${s.kekId})`;
        } finally {
          kek.dispose();
        }
      }
      stored = await readStored();
    }
    if (stored.length === 0) return await use(null);
    ring = await openFieldKeyringWithProvider(provider, stored);
    return await use(ring);
  } finally {
    ring?.dispose();
  }
}
