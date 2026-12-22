/**
 * 0333 ZK-database end-to-end against the real OpenBao container and
 * a real replayed 0337 database (CI only, throwaway material).
 *
 * Uses the production code paths, not doubles:
 *   - OpenBaoUserKeyTransit (src/lib/zkdb/transit.server.ts) over
 *     HTTPS + AppRole, once with the rout-zkdb-app policy
 *     (provision/wrap/unwrap/HMAC, no delete) and once with
 *     rout-zkdb-shred (destroy only, no encrypt/decrypt);
 *   - ZkDbService (provision/seal/open/index/lookup/shred);
 *   - the db/0333 SECURITY DEFINER functions as the only DB surface,
 *     reached as a NOINHERIT login that SET ROLEs to rout_app with
 *     the caller context pinned per transaction, exactly like the
 *     runtime. Direct table access is asserted refused.
 *
 * Phases (argv[2]):
 *   provision  publisher side, before replication: provision the
 *              per-user Transit key, seal + blind-index one field,
 *              open + lookup prove the round-trip. The wrapped DEK
 *              then replicates with the rest of the 0337 schema.
 *   activate   subscriber side, after drain + Merkle 0-drift: open
 *              and lookup the replicated rows, rewrap the wrapped
 *              DEK to the rotated Transit key version under the
 *              rout-kek-rewrap ceremony AppRole (rewrap-only, no
 *              decrypt), open again, then crypto-shred: DB begin,
 *              Transit key destroy + 404 read-back, DB complete,
 *              and the sealed field must no longer open.
 *
 * The rewrap row update itself runs over a separate owner
 * connection: db/0333 deliberately has no rewrap definer, so the
 * production sweep is an operator/migrator write until a future
 * migration adds one (that changes the 603-definer count and is
 * its own decision). CI proves the crypto and the row transition;
 * it does not invent a definer that does not exist.
 *
 * Environment (throwaway CI values only, never printed):
 *   EXIT_ZK_DB_URL / EXIT_ZK_OWNER_URL   postgresql:// URLs
 *   EXIT_TLS_CA_FILE/CERT_FILE/KEY_FILE  mTLS material for the login
 *   EXIT_OWNER_CERT_FILE/KEY_FILE        CN=postgres material
 *   EXIT_ZK_USER_ID / EXIT_ZK_EMAIL      seeded test user
 *   OPENBAO_ADDR / OPENBAO_CA_FILE       https listener + PKI CA
 *   OPENBAO_ROLE_ID_FILE / OPENBAO_SECRET_ID_FILE        app AppRole
 *   OPENBAO_SHRED_ROLE_ID_FILE / OPENBAO_SHRED_SECRET_ID_FILE
 *   OPENBAO_REWRAP_ROLE_ID_FILE / OPENBAO_REWRAP_SECRET_ID_FILE
 */
import { readFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import postgres from "postgres";
import { ZkDbService } from "../../src/lib/zkdb/service.server";
import { OpenBaoUserKeyTransit } from "../../src/lib/zkdb/transit.server";
import type { ZkDbPort } from "../../src/lib/zkdb/port";

const phase = process.argv[2];
if (phase !== "provision" && phase !== "activate") {
  console.error("FAIL zk_phase_unknown");
  process.exit(1);
}

function need(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    console.error(`FAIL zk_env_missing_${name}`);
    process.exit(1);
  }
  return value;
}

function check(name: string, ok: boolean): void {
  console.log(`${ok ? "PASS" : "FAIL"} zk_${name}`);
  if (!ok) process.exit(1);
}

const userId = need("EXIT_ZK_USER_ID");
const email = need("EXIT_ZK_EMAIL");
const ca = readFileSync(need("EXIT_TLS_CA_FILE"), "utf8");

function connect(url: string, certFile: string, keyFile: string) {
  return postgres(url, {
    ssl: {
      ca,
      cert: readFileSync(certFile, "utf8"),
      key: readFileSync(keyFile, "utf8"),
      servername: "localhost",
      rejectUnauthorized: true,
    },
    max: 1,
    prepare: false,
    onnotice: () => {},
    connect_timeout: 15,
  });
}

const db = connect(need("EXIT_ZK_DB_URL"), need("EXIT_TLS_CERT_FILE"), need("EXIT_TLS_KEY_FILE"));

type Row = Record<string, unknown>;

/** One definer call as rout_app with a pinned caller context. */
async function call<T>(caller: string | null, fn: (tx: postgres.TransactionSql) => Promise<T>): Promise<T> {
  return db.begin(async (tx) => {
    await tx.unsafe("set local role rout_app");
    await tx`select set_config('rout.current_user_id', ${caller ?? ""}, true),
                    set_config('rout.user_id', ${caller ?? ""}, true),
                    set_config('rout.workspace_id', '', true)`;
    return fn(tx);
  }) as Promise<T>;
}

const zkDb: ZkDbPort = {
  async registerKey(uid, keyName, wrappedDek, keyVersion) {
    const rows = await call<Row[]>(uid, (tx) =>
      tx`select public.rout_zk_key_register(${uid}, ${keyName}, ${wrappedDek}, ${keyVersion}) as result`);
    return rows[0]?.["result"] === "registered" ? "registered" : "exists";
  },
  async getKey(uid) {
    const rows = await call<Row[]>(uid, (tx) => tx`select * from public.rout_zk_key_get(${uid})`);
    const r = rows[0];
    if (!r) return null;
    return {
      status: r["status"] as "active" | "shredding" | "shredded",
      wrappedDek: (r["wrapped_dek"] as string | null) ?? null,
      transitKeyName: String(r["transit_key_name"]),
      transitKeyVersion: r["transit_key_version"] == null ? null : Number(r["transit_key_version"]),
    };
  },
  async putSealed(uid, field, ciphertext) {
    const rows = await call<Row[]>(uid, (tx) =>
      tx`select public.rout_zk_sealed_put(${uid}, ${field}, ${ciphertext}) as ok`);
    return rows[0]?.["ok"] === true;
  },
  async getSealed(uid, field) {
    const rows = await call<Row[]>(uid, (tx) =>
      tx`select public.rout_zk_sealed_get(${uid}, ${field}) as ciphertext`);
    return (rows[0]?.["ciphertext"] as string | null) ?? null;
  },
  async putBlindIndex(uid, field, index, version) {
    const hex = Buffer.from(index).toString("hex");
    const rows = await call<Row[]>(uid, (tx) =>
      tx`select public.rout_zk_blind_put(${uid}, ${field}, decode(${hex}, 'hex'), ${version}) as ok`);
    return rows[0]?.["ok"] === true;
  },
  async lookupBlindIndex(field, index, version) {
    const hex = Buffer.from(index).toString("hex");
    const rows = await call<Row[]>(null, (tx) =>
      tx`select public.rout_zk_blind_lookup(${field}, decode(${hex}, 'hex'), ${version}) as user_id`);
    return (rows[0]?.["user_id"] as string | null) ?? null;
  },
  async shredBegin(uid) {
    const rows = await call<Row[]>(null, (tx) => tx`select * from public.rout_zk_shred_begin(${uid})`);
    const r = rows[0];
    if (!r) return null;
    return {
      status: r["status"] as "active" | "shredding" | "shredded",
      transitKeyName: String(r["transit_key_name"]),
    };
  },
  async shredComplete(uid) {
    const rows = await call<Row[]>(null, (tx) =>
      tx`select public.rout_zk_shred_complete(${uid}) as ok`);
    return rows[0]?.["ok"] === true;
  },
  async disclosureHeads() {
    const rows = await call<Row[]>(null, (tx) => tx`select public.rout_zk_disclosure_heads() as head`);
    return rows.map((r) => String(r["head"]));
  },
  async auditHead() {
    throw new Error("zk_e2e: auditHead not exercised here");
  },
  async recordAnchor() {
    throw new Error("zk_e2e: recordAnchor not exercised here");
  },
  async latestAnchor() {
    throw new Error("zk_e2e: latestAnchor not exercised here");
  },
};

function transitFor(roleFile: string, secretFile: string): OpenBaoUserKeyTransit {
  return new OpenBaoUserKeyTransit({
    ROUT_KEK_PROVIDER: "openbao-transit",
    OPENBAO_ADDR: need("OPENBAO_ADDR"),
    OPENBAO_CA_FILE: need("OPENBAO_CA_FILE"),
    OPENBAO_ROLE_ID_FILE: roleFile,
    OPENBAO_SECRET_ID_FILE: secretFile,
  });
}

const appTransit = transitFor(need("OPENBAO_ROLE_ID_FILE"), need("OPENBAO_SECRET_ID_FILE"));
const appService = new ZkDbService(zkDb, appTransit);

/** AppRole login + one Transit call, for the ceremony rewrap. */
async function ceremonyRewrap(ciphertext: string): Promise<{ ciphertext: string; keyVersion: number }> {
  const addr = new URL(need("OPENBAO_ADDR"));
  const roleId = readFileSync(need("OPENBAO_REWRAP_ROLE_ID_FILE"), "utf8").trim();
  const secretId = readFileSync(need("OPENBAO_REWRAP_SECRET_ID_FILE"), "utf8").trim();
  const callBao = (path: string, body: Record<string, unknown>, token?: string) =>
    new Promise<{ status: number; json: Record<string, unknown> }>((resolve, reject) => {
      const payload = Buffer.from(JSON.stringify(body), "utf8");
      const req = httpsRequest(
        {
          method: "POST",
          hostname: addr.hostname,
          port: addr.port || 443,
          path,
          ca: readFileSync(need("OPENBAO_CA_FILE"), "utf8"),
          minVersion: "TLSv1.3",
          headers: {
            "content-type": "application/json",
            "content-length": payload.length,
            ...(token ? { "x-vault-token": token } : {}),
          },
          timeout: 10_000,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            try {
              resolve({
                status: res.statusCode ?? 0,
                json: JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>,
              });
            } catch {
              reject(new Error("zk_e2e: openbao response not json"));
            }
          });
        },
      );
      req.on("error", reject);
      req.end(payload);
    });
  const login = await callBao("/v1/auth/approle/login", { role_id: roleId, secret_id: secretId });
  const token = (login.json["auth"] as { client_token?: unknown } | undefined)?.client_token;
  if (login.status !== 200 || typeof token !== "string") throw new Error("zk_e2e: ceremony login failed");
  const context = Buffer.from(`rout-zkdb-dek-wrap-v1|${userId}`, "utf8").toString("base64");
  const res = await callBao(
    `/v1/transit/rewrap/rout-user-${userId}`,
    { ciphertext, context },
    token,
  );
  const data = res.json["data"] as { ciphertext?: unknown } | undefined;
  if (res.status !== 200 || typeof data?.ciphertext !== "string") {
    throw new Error(`zk_e2e: ceremony rewrap failed status=${res.status}`);
  }
  const match = /^vault:v([1-9][0-9]*):/.exec(data.ciphertext);
  if (!match) throw new Error("zk_e2e: rewrapped ciphertext shape");
  return { ciphertext: data.ciphertext, keyVersion: Number(match[1]) };
}

try {
  // Direct table access as rout_app must be refused (0333 revoke +
  // RLS with no policies): the definers are the only surface.
  let directRefused = false;
  try {
    await call(userId, (tx) => tx`select count(*) from public.zk_user_keys`);
  } catch {
    directRefused = true;
  }
  check("direct_table_access_refused", directRefused);

  if (phase === "provision") {
    // Step diagnostics: the production error is deliberately one
    // opaque ZkUnavailableError, so CI localises which step fails
    // without weakening that contract.
    for (const [step, fn] of [
      ["db_get_key", () => zkDb.getKey(userId)],
      ["transit_provision_key", () => appTransit.provisionUserKey(userId)],
      ["transit_wrap_unwrap", async () => {
        const dek = new Uint8Array(32).fill(7);
        const wrapped = await appTransit.wrapDek(userId, dek);
        const back = await appTransit.unwrapDek(userId, wrapped.ciphertext);
        if (!back.every((b) => b === 7)) throw new Error("dek mismatch");
      }],
      ["transit_blind_hmac", () =>
        appTransit.blindIndexHmac(new TextEncoder().encode("ci-probe"))],
    ] as const) {
      try {
        await fn();
        console.log(`PASS zk_step_${step}`);
      } catch {
        console.log(`FAIL zk_step_${step}`);
        throw new Error(`zk_step_failed_${step}`);
      }
    }
    check("provision_registered", (await appService.provision(userId)) === "registered");
    await appService.seal(userId, "email", email);
    await appService.indexField(userId, "email", email);
    check("seal_open_roundtrip", (await appService.open(userId, "email")) === email);
    check("blind_lookup_finds_user", (await appService.lookup("email", email)) === userId);
    check("blind_lookup_miss_is_null", (await appService.lookup("email", "nobody@example.test")) === null);
    const row = await zkDb.getKey(userId);
    check("wrapped_dek_v1", row?.transitKeyVersion === 1 && /^vault:v1:/.test(row?.wrappedDek ?? ""));
    console.log("ZK_PROVISION_PASS");
  } else {
    // Replicated rows open on the subscriber before any rewrap.
    check("replicated_seal_opens", (await appService.open(userId, "email")) === email);
    check("replicated_blind_lookup", (await appService.lookup("email", email)) === userId);
    const before = await zkDb.getKey(userId);
    check("replicated_wrapped_dek_v1", before?.transitKeyVersion === 1 && !!before.wrappedDek);

    // The harness rotated the per-user Transit key (break-glass
    // admin step); the ceremony role rewraps without decrypting.
    const rewrapped = await ceremonyRewrap(before!.wrappedDek!);
    check("rewrap_to_v2", rewrapped.keyVersion === 2 && rewrapped.ciphertext !== before!.wrappedDek);
    const owner = connect(
      need("EXIT_ZK_OWNER_URL"),
      need("EXIT_OWNER_CERT_FILE"),
      need("EXIT_OWNER_KEY_FILE"),
    );
    try {
      const updated = await owner`
        update public.zk_user_keys
           set wrapped_dek = ${rewrapped.ciphertext},
               transit_key_version = ${rewrapped.keyVersion}
         where user_id = ${userId} and transit_key_version = 1
        returning user_id`;
      check("rewrap_row_updated_once", updated.length === 1);
    } finally {
      await owner.end({ timeout: 5 }).catch(() => undefined);
    }
    check("seal_opens_after_rewrap", (await appService.open(userId, "email")) === email);

    // Crypto-shredding under the shred-only AppRole.
    const shredTransit = transitFor(
      need("OPENBAO_SHRED_ROLE_ID_FILE"),
      need("OPENBAO_SHRED_SECRET_ID_FILE"),
    );
    const shredService = new ZkDbService(zkDb, shredTransit);
    check("shredded", (await shredService.shred(userId)) === "shredded");
    const after = await zkDb.getKey(userId);
    check(
      "tombstone_wrapped_dek_gone",
      after?.status === "shredded" && after.wrappedDek === null,
    );
    // The sealed row is wiped by shred-complete, so open() returns
    // null; the cryptographic proof is that the previously valid
    // wrapped DEK itself no longer unwraps — a backup holding the
    // old row + ciphertext can never open it again.
    check("sealed_field_gone_after_shred",
      (await appService.open(userId, "email")) === null);
    let unwrapRefused = false;
    try {
      await appTransit.unwrapDek(userId, rewrapped.ciphertext);
    } catch {
      unwrapRefused = true;
    }
    check("wrapped_dek_unopenable_after_shred", unwrapRefused);
    check("blind_lookup_gone_after_shred", (await appService.lookup("email", email)) === null);
    console.log("ZK_ACTIVATE_PASS");
  }
} catch (error) {
  console.error(`FAIL zk_e2e ${error instanceof Error ? error.message : "unknown"}`);
  process.exit(1);
} finally {
  await db.end({ timeout: 5 }).catch(() => undefined);
}
