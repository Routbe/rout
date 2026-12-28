/**
 * SIGKILL chaos harness for the keyring sweep runner against a
 * real PostgreSQL 18 and the compiled Rust Key-Broker.
 *
 * For every kill point (each transaction boundary of sweep.ts):
 * reset fixture schema, seed legacy rows, run the sweep as a
 * subprocess that SIGKILLs itself at that boundary, rerun clean,
 * verify, rerun again (must migrate 0). Invariants asserted from
 * the database + broker, not from runner self-report alone:
 * row count unchanged, every non-empty row opens via the broker
 * as kr2.v2.s1, stored hash equals the current pepper
 * candidate, journal has a done row per migrated row, no row
 * lost or corrupted. Plus deterministic CAS-miss (concurrent
 * change never overwritten), duplicate-hash (unique constraint
 * blocks hash migration, journal records it, verify gate fails)
 * and corrupt-row (abort, row untouched) cases, and the
 * dual-lookup join function finding a v1-hash row.
 *
 * Ephemeral synthetic material only. Usage:
 *   DATABASE_URL=postgres://... bun tools/keyring-sweep/chaos.ts <broker-binary>
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import postgres from "postgres";
import {
  openWithKeyring,
  pepperedHashCandidates,
  readKeyring,
  sealWithKeyring,
  type Keyring,
} from "../../src/lib/crypto/keyring.ts";

const BROKER = process.argv[2];
if (!BROKER) throw new Error("usage: chaos.ts <rout-key-broker>");
const DATABASE_URL = process.env["DATABASE_URL"];
if (!DATABASE_URL) throw new Error("DATABASE_URL required");
const uid = process.getuid!();
const enc = new TextEncoder();
const V1 = "1".repeat(48);
const V2 = "2".repeat(48);
const PURPOSE = { label: "rout-subscriber-aes" };
const HASH_LABEL = "rout-subscriber-hash";
const OWNER = "11111111-1111-4111-8111-111111111111";
const ROWS = 24;

let passes = 0;
function check(cond: unknown, label: string): asserts cond {
  if (!cond) throw new Error(`FAIL ${label}`);
  passes += 1;
  console.log(`PASS ${label}`);
}

const lp = (value: string | Uint8Array) => {
  const bytes = typeof value === "string" ? enc.encode(value) : value;
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
};
const cat = (parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
function provisioning(): Uint8Array {
  const seeds = new Uint8Array(128);
  crypto.getRandomValues(seeds);
  const slot = cat([
    lp("SUBSCRIBER_ENCRYPTION_KEY"), lp(PURPOSE.label), new Uint8Array([1, 2]),
    lp(V2), lp(V1), lp("subscriber:"),
  ]);
  // Pepper slot kind 3: purpose is the legacy hash label, same
  // material pair; dual-lookup candidates via typed op 0x16.
  const pepperSlot = cat([
    lp("SUBSCRIBER_ENCRYPTION_KEY_PEPPER"), lp(HASH_LABEL),
    new Uint8Array([3, 2]), lp(V2), lp(V1),
  ]);
  const body = cat([
    enc.encode("RKB2PROV"), lp(seeds), new Uint8Array([2]), slot, pepperSlot,
  ]);
  const out = new Uint8Array(4 + body.length);
  new DataView(out.buffer).setUint32(0, body.length);
  out.set(body, 4);
  return out;
}

interface Running { proc: ChildProcess; runtime: string; dir: string }
async function startBroker(): Promise<Running> {
  const dir = mkdtempSync(join(tmpdir(), "keyring-sweep-chaos-"));
  const runtime = join(dir, "run");
  const proc = spawn(BROKER, [
    "--runtime-dir", runtime, "--expect-uid", String(uid), "--epoch", "1",
  ], { stdio: ["pipe", "pipe", "pipe"] });
  let err = "";
  proc.stderr!.on("data", (c: Buffer) => { err += c.toString(); });
  proc.stdin!.end(provisioning());
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`broker READY timeout: ${err}`)), 10_000);
    proc.stdout!.on("data", (c: Buffer) => {
      if (c.toString().startsWith("READY ")) { clearTimeout(timer); resolve(); }
    });
    proc.on("exit", (code) => { clearTimeout(timer); reject(new Error(`broker exited ${code}: ${err}`)); });
  });
  const deadline = Date.now() + 10_000;
  while (!err.includes("seccomp_ok")) {
    if (proc.exitCode !== null) throw new Error(`broker died in lockdown: ${err}`);
    if (Date.now() > deadline) throw new Error(`broker lockdown timeout: ${err}`);
    await new Promise((r) => setTimeout(r, 25));
  }
  return { proc, runtime, dir };
}
function stopBroker(r: Running) {
  r.proc.kill("SIGTERM");
  rmSync(r.dir, { recursive: true, force: true });
}
function brokerRing(r: Running): Keyring {
  const ring = readKeyring("SUBSCRIBER_ENCRYPTION_KEY", {
    ROUT_KEYRING_KR2_SEALING: "1",
    ROUT_KEY_BROKER_KR2_SOCKET: join(r.runtime, "kr2.sock"),
    ROUT_KEY_BROKER_EPOCH: "1",
  });
  if (!ring) throw new Error("broker ring null");
  return ring;
}
const legacyRing = (): Keyring => {
  const ring = readKeyring("SUBSCRIBER_ENCRYPTION_KEY", {
    SUBSCRIBER_ENCRYPTION_KEY: V1,
  });
  if (!ring) throw new Error("legacy ring null");
  return ring;
};
const windowRing = (r: Running): Keyring => {
  // Gate on + window material + broker: pepper candidates route
  // through the broker op, never an env-pepper fallback.
  const ring = readKeyring("SUBSCRIBER_ENCRYPTION_KEY", {
    ROUT_KEYRING_KR2_SEALING: "1",
    SUBSCRIBER_ENCRYPTION_KEY: V2,
    SUBSCRIBER_ENCRYPTION_KEY_PREVIOUS: V1,
    ROUT_KEY_BROKER_KR2_SOCKET: join(r.runtime, "kr2.sock"),
    ROUT_KEY_BROKER_EPOCH: "1",
  });
  if (!ring) throw new Error("window ring null");
  return ring;
};

const sql = postgres(DATABASE_URL, { max: 1, onnotice: () => {} });
const schemaSql = readFileSync(join(import.meta.dir, "schema.sql"), "utf8");
const rowId = (i: number) =>
  `22222222-2222-4222-8222-${String(i).padStart(12, "0")}`;

async function resetAndSeed(running: Running) {
  await sql.unsafe("drop schema if exists keyring_sweep_fixture cascade");
  await sql.unsafe(schemaSql);
  const legacy = legacyRing();
  // Legacy stored hash = v1 pepper candidate from the broker op
  // (byte-identical to the former TS env HMAC, removed in wave4
  // block3: pepper is broker-only in every gate state, so seeding
  // a legacy hash goes through the window ring, never env HMAC).
  const legacyHash = async (email: string) => {
    const candidates = await pepperedHashCandidates(
      windowRing(running), HASH_LABEL, email,
    );
    const v1 = candidates.find((c) => c.kid === "v1");
    if (!v1) throw new Error("v1 pepper candidate missing");
    return v1;
  };
  for (let i = 0; i < ROWS; i++) {
    const email = `user${i}@example.test`;
    const sealed = await sealWithKeyring(
      legacy, PURPOSE, `subscriber:${OWNER}:root`, email,
    );
    const hash = await legacyHash(email);
    await sql`
      insert into keyring_sweep_fixture.sweep_rows
        (id, owner_user_id, space, email_hash, email_ciphertext, email_iv)
      values (${rowId(i)}, ${OWNER}, 'root', ${hash!.hash},
              ${sealed.ciphertext}, ${sealed.iv})`;
  }
  // One already-current row and one unsubscribed empty row.
  const ring = brokerRing(running);
  const current = await sealWithKeyring(
    ring, PURPOSE, `subscriber:${OWNER}:root`, "current@example.test",
  );
  const [currentHash] = await pepperedHashCandidates(
    ring, HASH_LABEL, "current@example.test",
  );
  await sql`
    insert into keyring_sweep_fixture.sweep_rows
      (id, owner_user_id, space, email_hash, email_ciphertext, email_iv)
    values (${rowId(100)}, ${OWNER}, 'root', ${currentHash!.hash},
            ${current.ciphertext}, ${current.iv})`;
  const emptyHash = await legacyHash("gone@example.test");
  await sql`
    insert into keyring_sweep_fixture.sweep_rows
      (id, owner_user_id, space, email_hash, email_ciphertext, email_iv, status)
    values (${rowId(101)}, ${OWNER}, 'root', ${emptyHash!.hash}, '', '', 'unsubscribed')`;
}

function runSweep(running: Running, sweepId: string, extra: Record<string, string> = {}) {
  const result = spawnSync("bun", ["tools/keyring-sweep/sweep.ts", extra["MODE"] ?? "sweep"], {
    encoding: "utf8",
    timeout: 120_000,
    env: {
      ...process.env,
      DATABASE_URL,
      ROUT_KEYRING_KR2_SEALING: "1",
      ROUT_KEY_BROKER_KR2_SOCKET: join(running.runtime, "kr2.sock"),
      ROUT_KEY_BROKER_EPOCH: "1",
      SUBSCRIBER_ENCRYPTION_KEY: V2,
      SUBSCRIBER_ENCRYPTION_KEY_PREVIOUS: V1,
      KEYRING_SWEEP_CONFIRM: "fixture-or-approved-sweep",
      KEYRING_SWEEP_ID: sweepId,
      KEYRING_SWEEP_BATCH: "8",
      ...extra,
    },
  });
  return result;
}
const lastJson = (out: string) => JSON.parse(out.trim().split("\n").at(-1)!);

async function assertConverged(running: Running, label: string) {
  const ring = brokerRing(running);
  const rows = await sql<{
    id: string; email_hash: string; email_ciphertext: string; email_iv: string;
  }[]>`select id, email_hash, email_ciphertext, email_iv
         from keyring_sweep_fixture.sweep_rows order by id`;
  check(rows.length === ROWS + 2, `${label}: row count unchanged (${rows.length})`);
  let opened = 0;
  for (const row of rows) {
    if (row.email_ciphertext === "") continue;
    check(row.email_ciphertext.startsWith("kr2.v2.s1."),
      `${label}: row ${row.id.slice(-4)} at kr2.v2.s1`);
    const pt = await openWithKeyring(
      ring, PURPOSE, `subscriber:${OWNER}:root`, row.email_ciphertext, row.email_iv,
    );
    check(pt !== null, `${label}: row ${row.id.slice(-4)} opens via broker`);
    const candidates = await pepperedHashCandidates(
      ring, HASH_LABEL, pt!.plaintext,
    );
    check(row.email_hash === candidates[0]!.hash && candidates.length === 2,
      `${label}: row ${row.id.slice(-4)} hash is current dual-lookup candidate`);
    opened += 1;
  }
  check(opened === ROWS + 1, `${label}: ${opened} rows open, 0 lost/corrupt`);
  const [journal] = await sql<{ done: number; claimed: number }[]>`
    select count(*) filter (where state = 'done')::int as done,
           count(*) filter (where state = 'claimed')::int as claimed
      from keyring_sweep_fixture.keyring_sweep_journal`;
  check(journal!.done >= ROWS, `${label}: journal done=${journal!.done} >= migrated ${ROWS}`);
  check(journal!.claimed === 0, `${label}: no journal row left claimed`);
}

const KILL_POINTS = [
  "after_claim_commit", "after_broker_open", "after_blind_index",
  "after_broker_seal", "after_verify_new", "before_cas_tx",
  "inside_cas_tx", "after_cas_commit", "mid_batch_between_rows",
  "during_verify",
];

for (const killPoint of KILL_POINTS) {
  const running = await startBroker();
  try {
    await resetAndSeed(running);
    const sweepId = crypto.randomUUID();
    if (killPoint === "during_verify") {
      const clean = runSweep(running, sweepId);
      check(clean.status === 0, `${killPoint}: pre-sweep clean (${clean.stdout} ${clean.stderr})`);
      const killed = runSweep(running, sweepId, { MODE: "verify", KEYRING_SWEEP_KILL_AT: killPoint });
      check(killed.signal === "SIGKILL", `${killPoint}: verify SIGKILLed (signal=${killed.signal})`);
    } else {
      const killed = runSweep(running, sweepId, { KEYRING_SWEEP_KILL_AT: killPoint });
      check(killed.signal === "SIGKILL", `${killPoint}: sweep SIGKILLed (signal=${killed.signal})`);
      const rerun = runSweep(running, sweepId);
      check(rerun.status === 0, `${killPoint}: rerun converges (${rerun.stdout} ${rerun.stderr})`);
    }
    const verify = runSweep(running, sweepId, { MODE: "verify" });
    check(verify.status === 0, `${killPoint}: verify gate passes (${verify.stdout})`);
    const again = runSweep(running, sweepId);
    check(again.status === 0 && lastJson(again.stdout).migrated === 0,
      `${killPoint}: idempotent rerun migrates 0`);
    await assertConverged(running, killPoint);
  } finally {
    stopBroker(running);
  }
}

/* Dual-lookup join: v1-hash row found via candidates pre-sweep. */
{
  const running = await startBroker();
  try {
    await resetAndSeed(running);
    const candidates = await pepperedHashCandidates(
      windowRing(running), HASH_LABEL, "user0@example.test",
    );
    check(candidates.length === 2 && candidates[0]!.kid === "v2",
      "dual-lookup: candidates [v2, v1] in window");
    const [existing] = await sql<{ outcome: string }[]>`
      select keyring_sweep_fixture.join_dual_lookup(
        ${rowId(200)}, ${OWNER}, 'root',
        ${candidates.map((c) => c.hash)}, ${candidates[0]!.hash},
        'kr2.v2.s1.fixture', 'fixture-iv') as outcome`;
    check(existing!.outcome === "existing",
      "dual-lookup: v1-hash person found, no second identity");
    const fresh = await pepperedHashCandidates(
      windowRing(running), HASH_LABEL, "fresh@example.test",
    );
    const [inserted] = await sql<{ outcome: string }[]>`
      select keyring_sweep_fixture.join_dual_lookup(
        ${rowId(201)}, ${OWNER}, 'root',
        ${fresh.map((c) => c.hash)}, ${fresh[0]!.hash},
        'kr2.v2.s1.fixture', 'fixture-iv') as outcome`;
    check(inserted!.outcome === "inserted", "dual-lookup: new person inserted with current hash");
    await sql`delete from keyring_sweep_fixture.sweep_rows where id = ${rowId(201)}`;
  } finally { stopBroker(running); }
}

/* CAS-miss: concurrent change after claim is never overwritten. */
{
  const running = await startBroker();
  try {
    await resetAndSeed(running);
    const sweepId = crypto.randomUUID();
    const killed = runSweep(running, sweepId, { KEYRING_SWEEP_KILL_AT: "after_claim_commit" });
    check(killed.signal === "SIGKILL", "cas-miss: killed after claim");
    const legacy = legacyRing();
    const resealed = await sealWithKeyring(
      legacy, PURPOSE, `subscriber:${OWNER}:root`, "user0@example.test",
    );
    await sql`update keyring_sweep_fixture.sweep_rows
                 set email_ciphertext = ${resealed.ciphertext}, email_iv = ${resealed.iv}
               where id = ${rowId(0)}`;
    const rerun = runSweep(running, sweepId);
    check(rerun.status === 0 && lastJson(rerun.stdout).cas_miss >= 1,
      `cas-miss: concurrent change reported (${rerun.stdout.trim()})`);
    const [row] = await sql<{ email_ciphertext: string }[]>`
      select email_ciphertext from keyring_sweep_fixture.sweep_rows where id = ${rowId(0)}`;
    check(row!.email_ciphertext === resealed.ciphertext,
      "cas-miss: concurrent value not overwritten");
    const third = runSweep(running, sweepId);
    check(third.status === 0, "cas-miss: next run re-drives and converges");
    await assertConverged(running, "cas-miss");
  } finally { stopBroker(running); }
}

/* Duplicate hash: unique constraint blocks hash migration only. */
{
  const running = await startBroker();
  try {
    await resetAndSeed(running);
    const legacy = legacyRing();
    const email = "user1@example.test";
    const sealed = await sealWithKeyring(legacy, PURPOSE, `subscriber:${OWNER}:root`, email);
    const candidates = await pepperedHashCandidates(windowRing(running), HASH_LABEL, email);
    await sql`
      insert into keyring_sweep_fixture.sweep_rows
        (id, owner_user_id, space, email_hash, email_ciphertext, email_iv)
      values (${rowId(300)}, ${OWNER}, 'root', ${candidates[0]!.hash},
              ${sealed.ciphertext}, ${sealed.iv})`;
    const sweepId = crypto.randomUUID();
    const run = runSweep(running, sweepId);
    check(run.status === 0 && lastJson(run.stdout).duplicate_hash === 1,
      `duplicate: hash block journalled (${run.stdout.trim()})`);
    const verify = runSweep(running, sweepId, { MODE: "verify" });
    check(verify.status === 4 && lastJson(verify.stdout).hash_blocked === 1,
      "duplicate: verify gate refuses window close");
    const rows = await sql<{ email_ciphertext: string }[]>`
      select email_ciphertext from keyring_sweep_fixture.sweep_rows
       where id in (${rowId(1)}, ${rowId(300)})`;
    check(rows.every((r) => r.email_ciphertext.startsWith("kr2.v2.s1.")),
      "duplicate: both ciphertexts still migrated");
  } finally { stopBroker(running); }
}

/* Corrupt row: abort, row untouched, journal stays claimed. */
{
  const running = await startBroker();
  try {
    await resetAndSeed(running);
    await sql`update keyring_sweep_fixture.sweep_rows
                 set email_ciphertext = 'AAAAcorruptAAAA' where id = ${rowId(0)}`;
    const run = runSweep(running, crypto.randomUUID());
    check(run.status === 2, `corrupt: sweep aborts fail-closed (${run.stdout.trim()})`);
    const [row] = await sql<{ email_ciphertext: string }[]>`
      select email_ciphertext from keyring_sweep_fixture.sweep_rows where id = ${rowId(0)}`;
    check(row!.email_ciphertext === "AAAAcorruptAAAA", "corrupt: row never overwritten");
  } finally { stopBroker(running); }
}

await sql.end({ timeout: 5 });
console.log(`CHAOS ALL PASS (${passes} checks, ${KILL_POINTS.length} kill points)`);
