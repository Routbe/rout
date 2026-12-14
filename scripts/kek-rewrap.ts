/**
 * KEK rewrap ceremony (docs/security/OPENBAO-TRANSIT.md). Owner-run only,
 * never part of the running app, never scheduled.
 *
 *   bun scripts/kek-rewrap.ts                      dry-run inventory (counts only)
 *   bun scripts/kek-rewrap.ts --apply-env-to-transit
 *   bun scripts/kek-rewrap.ts --rotate
 *
 * --apply-env-to-transit is the one moment both custody worlds exist in one
 * process: the legacy env KEKs open RVK1/RFK1/secretbox-v1/support-v1
 * values, OpenBao Transit wraps them as RVK2/RFK2/ob2., every new value is
 * verified by opening it before the row is updated, and the update itself
 * is the narrow guard transition db/0330 allows. The app runtime can never
 * do this: kek-provider refuses static KEKs in transit mode, so this script
 * constructs its provider from a scrubbed env copy. Run it in a maintenance
 * window with writes frozen, then sweep again (idempotent) before flipping
 * ROUT_KEK_PROVIDER and removing the static KEKs.
 *
 * --rotate assumes transit mode already live and NO static KEK in the
 * environment: it calls the Transit rewrap endpoint (ceremony role
 * rout-kek-rewrap, no decrypt capability) to move v2 wraps to the latest
 * key version after a key rotation. Plaintext never exists in this mode.
 *
 * Output is counts and fixed codes only: no plaintext, ciphertext, key id
 * or credential material is ever printed. Needs MIGRATION_URL (owner).
 */
import { closeDirect, sqlRequest } from "./db-direct";
import { deriveFieldKek, fieldKeyContext } from "../src/lib/profile-private/field-keys";
import { deriveVaultKek } from "../src/lib/vault/server-kek";
import { kekProvider, type KekProvider } from "../src/lib/kek/kek-provider.server";
import { decodeTransitWrap, encodeTransitWrap, isTransitWrap, sameBytes } from "../src/lib/kek/wrap-format";
import { isDekEnvelope, rewrapDekEnvelopeValue } from "../src/lib/kek/dek-envelope.server";

const applyEnvToTransit = process.argv.includes("--apply-env-to-transit");
const rotate = process.argv.includes("--rotate");
if (applyEnvToTransit && rotate) throw new Error("kies één modus: --apply-env-to-transit of --rotate");

const bytes = (v: unknown): Uint8Array =>
  v instanceof Uint8Array ? v : new Uint8Array(Buffer.from(String(v).replace(/^\\x/, ""), "hex"));

function ceremonyProvider(): KekProvider {
  // Scrubbed copy: the provider must see transit mode without static KEKs,
  // exactly like the Phase 5 app will. The legacy KEKs stay in process.env
  // for the legacy openers below and are never handed to the provider.
  const env: Record<string, string | undefined> = { ...process.env, ROUT_KEK_PROVIDER: "openbao-transit" };
  delete env["ROUT_VAULT_KEK"];
  delete env["PSP_ENCRYPTION_KEY"];
  return kekProvider(env, { mode: "public" });
}

async function inventory(): Promise<void> {
  const counts = async (label: string, query: string) => {
    const rows = (await sqlRequest({ query })).rows;
    console.log(`[kek-rewrap] ${label}: ${JSON.stringify(rows[0] ?? {})}`);
  };
  await counts(
    "server_keys",
    `select count(*) filter (where substring(wrapped_seed from 1 for 4) = '\\x52564b31')::int as rvk1,
            count(*) filter (where substring(wrapped_seed from 1 for 4) = '\\x52564b32')::int as rvk2,
            count(*)::int as total from vault_enclave.server_keys`,
  );
  await counts(
    "profile_field_keys",
    `select count(*) filter (where substring(wrapped_key from 1 for 4) = '\\x52464b31')::int as rfk1,
            count(*) filter (where substring(wrapped_key from 1 for 4) = '\\x52464b32')::int as rfk2,
            count(*)::int as total from vault_enclave.profile_field_keys`,
  );
  for (const table of ["psp_credentials", "workspace_psp_credentials", "supporter_credentials"]) {
    await counts(
      table,
      `select count(*) filter (where ciphertext like 'ob2.%')::int as ob2,
              count(*) filter (where ciphertext not like 'ob2.%')::int as legacy,
              count(*)::int as total from public.${table}`,
    );
  }
  // Secretbox values this script does not rewrap yet: a non-zero legacy
  // count here blocks the provider flip until their sweep exists.
  for (const table of ["user_integrations", "user_presence_connections"]) {
    await counts(
      `${table} (BLOCKER-check)`,
      `select count(*) filter (where access_token_enc like 'ob2.%')::int as ob2,
              count(*) filter (where access_token_enc is not null and access_token_enc not like 'ob2.%')::int as legacy
       from public.${table}`,
    );
  }
}

const SEED_CONTEXT_LABEL = new TextEncoder().encode("rout.vault.server-seed.v2");
function seedContext(kid: Uint8Array): Uint8Array {
  const out = new Uint8Array(SEED_CONTEXT_LABEL.length + kid.length);
  out.set(SEED_CONTEXT_LABEL);
  out.set(kid, SEED_CONTEXT_LABEL.length);
  return out;
}

async function rewrapKeyRings(provider: KekProvider): Promise<void> {
  const vaultSecret = process.env["ROUT_VAULT_KEK"];
  if (!vaultSecret) throw new Error("ROUT_VAULT_KEK missing (ceremony needs the legacy KEK once)");
  const serverRows = (await sqlRequest({ query: "select kid, wrapped_seed, kek_id from vault_enclave.server_keys" })).rows;
  let done = 0;
  for (const row of serverRows) {
    const kid = bytes(row["kid"]);
    const wrapped = bytes(row["wrapped_seed"]);
    if (isTransitWrap(wrapped, "RVK2")) continue;
    const kek = deriveVaultKek(vaultSecret);
    let seed: Uint8Array;
    try {
      seed = kek.unwrap(kid, wrapped);
    } finally {
      kek.dispose();
    }
    try {
      const { ciphertext } = await provider.wrap("vault-seed", seedContext(kid), seed);
      const check = await provider.unwrap("vault-seed", seedContext(kid), ciphertext);
      const ok = sameBytes(check, seed);
      check.fill(0);
      if (!ok) throw new Error("verify_failed:server_keys");
      const kekId = provider.kekId("vault-seed");
      const next = encodeTransitWrap("RVK2", kekId, ciphertext);
      const res = await sqlRequest({
        query: "update vault_enclave.server_keys set wrapped_seed = $1, kek_id = $2 where kid = $3",
        params: [Buffer.from(next), Buffer.from(kekId), Buffer.from(kid)],
      });
      if (res.rowCount !== 1) throw new Error("update_failed:server_keys");
      done++;
    } finally {
      seed.fill(0);
    }
  }
  console.log(`[kek-rewrap] server_keys rewrapped: ${done}`);

  const fieldRows = (await sqlRequest({ query: "select version, kid, wrapped_key from vault_enclave.profile_field_keys" })).rows;
  done = 0;
  for (const row of fieldRows) {
    const version = Number(row["version"]);
    const kid = bytes(row["kid"]);
    const wrapped = bytes(row["wrapped_key"]);
    if (isTransitWrap(wrapped, "RFK2")) continue;
    const kek = deriveFieldKek(vaultSecret);
    let key: Uint8Array;
    try {
      key = kek.unwrap(version, kid, wrapped);
    } finally {
      kek.dispose();
    }
    try {
      const { ciphertext } = await provider.wrap("profile-field", fieldKeyContext(version, kid), key);
      const check = await provider.unwrap("profile-field", fieldKeyContext(version, kid), ciphertext);
      const ok = sameBytes(check, key);
      check.fill(0);
      if (!ok) throw new Error("verify_failed:profile_field_keys");
      const kekId = provider.kekId("profile-field");
      const next = encodeTransitWrap("RFK2", kekId, ciphertext);
      const res = await sqlRequest({
        query: "update vault_enclave.profile_field_keys set wrapped_key = $1, kek_id = $2 where version = $3",
        params: [Buffer.from(next), Buffer.from(kekId), version],
      });
      if (res.rowCount !== 1) throw new Error("update_failed:profile_field_keys");
      done++;
    } finally {
      key.fill(0);
    }
  }
  console.log(`[kek-rewrap] profile_field_keys rewrapped: ${done}`);
}

type ValueRow = { ciphertext: string; iv: string; aad: string; update: (next: { ciphertext: string; iv: string }) => Promise<void> };

async function rewrapValues(
  provider: KekProvider,
  label: string,
  purpose: "psp" | "support-credential",
  contextLabel: string,
  rows: ValueRow[],
  openLegacy: (ciphertext: string, iv: string, aad: string) => Promise<string>,
): Promise<void> {
  let done = 0;
  for (const row of rows) {
    if (isDekEnvelope(row.ciphertext)) continue;
    const next = await rewrapDekEnvelopeValue(provider, purpose, contextLabel, row.aad, row, openLegacy);
    await row.update(next);
    done++;
  }
  console.log(`[kek-rewrap] ${label} rewrapped: ${done}`);
}

async function rewrapStoredValues(provider: KekProvider): Promise<void> {
  if (!process.env["PSP_ENCRYPTION_KEY"]) throw new Error("PSP_ENCRYPTION_KEY missing (ceremony needs the legacy key once)");
  const { open: openSecretbox } = await import("../src/lib/crypto/secretbox.server");
  const { openCredential } = await import("../src/lib/support/credential-seal.server");
  // Legacy openers must run in env mode: the ceremony process itself never
  // sets ROUT_KEK_PROVIDER, only the scrubbed provider copy does.
  const envProvider = kekProvider({ ...process.env, ROUT_KEK_PROVIDER: "env", OPENBAO_ADDR: undefined }, { mode: "public" });

  const psp = (await sqlRequest({ query: "select user_id, provider, ciphertext, iv from public.psp_credentials" })).rows;
  await rewrapValues(provider, "psp_credentials", "psp", "rout.psp.v2",
    psp.map((r) => ({
      ciphertext: String(r["ciphertext"]), iv: String(r["iv"]),
      aad: `${String(r["user_id"])}:${String(r["provider"])}`,
      update: async (next) => {
        const res = await sqlRequest({
          query: "update public.psp_credentials set ciphertext = $1, iv = $2 where user_id = $3 and provider = $4",
          params: [next.ciphertext, next.iv, String(r["user_id"]), String(r["provider"])],
        });
        if (res.rowCount !== 1) throw new Error("update_failed:psp_credentials");
      },
    })),
    (ct, iv, aad) => openSecretbox(ct, iv, aad, { provider: envProvider }));

  const ws = (await sqlRequest({ query: "select workspace_id, provider, ciphertext, iv from public.workspace_psp_credentials" })).rows;
  await rewrapValues(provider, "workspace_psp_credentials", "psp", "rout.psp.v2",
    ws.map((r) => ({
      ciphertext: String(r["ciphertext"]), iv: String(r["iv"]),
      aad: `workspace:${String(r["workspace_id"])}:${String(r["provider"])}`,
      update: async (next) => {
        const res = await sqlRequest({
          query: "update public.workspace_psp_credentials set ciphertext = $1, iv = $2 where workspace_id = $3 and provider = $4",
          params: [next.ciphertext, next.iv, String(r["workspace_id"]), String(r["provider"])],
        });
        if (res.rowCount !== 1) throw new Error("update_failed:workspace_psp_credentials");
      },
    })),
    (ct, iv, aad) => openSecretbox(ct, iv, aad, { provider: envProvider }));

  const support = (await sqlRequest({ query: "select donation_id, ciphertext, iv from public.supporter_credentials" })).rows;
  await rewrapValues(provider, "supporter_credentials", "support-credential", "rout.support.credential.v2",
    support.map((r) => ({
      ciphertext: String(r["ciphertext"]), iv: String(r["iv"]),
      aad: `rout.support.credential|${String(r["donation_id"])}`,
      update: async (next) => {
        const res = await sqlRequest({
          query: "update public.supporter_credentials set ciphertext = $1, iv = $2 where donation_id = $3",
          params: [next.ciphertext, next.iv, String(r["donation_id"])],
        });
        if (res.rowCount !== 1) throw new Error("update_failed:supporter_credentials");
      },
    })),
    (ct, iv, aad) => openCredential(aad.replace("rout.support.credential|", ""), ct, iv, { provider: envProvider }));
}

async function rotateKeyRings(provider: KekProvider): Promise<void> {
  if (process.env["ROUT_VAULT_KEK"] || process.env["PSP_ENCRYPTION_KEY"]) {
    throw new Error("static KEK present: --rotate runs after the flip, without env KEKs");
  }
  const serverRows = (await sqlRequest({ query: "select kid, wrapped_seed from vault_enclave.server_keys" })).rows;
  let done = 0;
  for (const row of serverRows) {
    const kid = bytes(row["kid"]);
    const wrapped = bytes(row["wrapped_seed"]);
    if (!isTransitWrap(wrapped, "RVK2")) throw new Error("legacy_wrap_present:server_keys (run --apply-env-to-transit first)");
    const decoded = decodeTransitWrap(wrapped, "RVK2");
    const next = await provider.rewrap("vault-seed", seedContext(kid), decoded.ciphertext);
    if (next.keyVersion === decoded.keyVersion) continue;
    const kekId = provider.kekId("vault-seed");
    const res = await sqlRequest({
      query: "update vault_enclave.server_keys set wrapped_seed = $1, kek_id = $2 where kid = $3",
      params: [Buffer.from(encodeTransitWrap("RVK2", kekId, next.ciphertext)), Buffer.from(kekId), Buffer.from(kid)],
    });
    if (res.rowCount !== 1) throw new Error("update_failed:server_keys");
    done++;
  }
  console.log(`[kek-rewrap] server_keys rotated: ${done}`);

  const fieldRows = (await sqlRequest({ query: "select version, kid, wrapped_key from vault_enclave.profile_field_keys" })).rows;
  done = 0;
  for (const row of fieldRows) {
    const version = Number(row["version"]);
    const kid = bytes(row["kid"]);
    const wrapped = bytes(row["wrapped_key"]);
    if (!isTransitWrap(wrapped, "RFK2")) throw new Error("legacy_wrap_present:profile_field_keys (run --apply-env-to-transit first)");
    const decoded = decodeTransitWrap(wrapped, "RFK2");
    const next = await provider.rewrap("profile-field", fieldKeyContext(version, kid), decoded.ciphertext);
    if (next.keyVersion === decoded.keyVersion) continue;
    const kekId = provider.kekId("profile-field");
    const res = await sqlRequest({
      query: "update vault_enclave.profile_field_keys set wrapped_key = $1, kek_id = $2 where version = $3",
      params: [Buffer.from(encodeTransitWrap("RFK2", kekId, next.ciphertext)), Buffer.from(kekId), version],
    });
    if (res.rowCount !== 1) throw new Error("update_failed:profile_field_keys");
    done++;
  }
  console.log(`[kek-rewrap] profile_field_keys rotated: ${done}`);
  console.log("[kek-rewrap] ob2. DEK rotation for psp/support values: rewrap endpoint per row is a follow-up sweep; see docs/security/OPENBAO-TRANSIT.md");
}

async function main(): Promise<void> {
  await inventory();
  if (!applyEnvToTransit && !rotate) {
    console.log("[kek-rewrap] dry run: nothing written. --apply-env-to-transit or --rotate to act.");
    return;
  }
  const provider = ceremonyProvider();
  if (applyEnvToTransit) {
    await rewrapKeyRings(provider);
    await rewrapStoredValues(provider);
  } else {
    await rotateKeyRings(provider);
  }
  await inventory();
}

main()
  .catch((error) => {
    console.error(`[kek-rewrap] failed: ${error instanceof Error ? error.message : "error"}`);
    process.exitCode = 1;
  })
  .finally(() => closeDirect());
