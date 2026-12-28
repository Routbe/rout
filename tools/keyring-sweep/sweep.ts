/**
 * Keyring rewrap sweep runner (never-blind-16, #340 follow-up):
 * CAS + journal batch migration of subscriber rows from legacy /
 * kr2.v1 ciphertext to kr2.v2.s1, with pepper-hash migration to
 * the current kid, dual-lookup verification per row, and s1
 * seal/open + pepper candidates (typed op 0x16, slot
 * SUBSCRIBER_ENCRYPTION_KEY_PEPPER) inside the Rust Key-Broker.
 * Legacy untagged rows can only open with the window ring
 * (current+previous env material present, gate on, broker
 * configured): that material presence is the named rotation
 * window state, removed after the sweep and dual-lookup close.
 * S1 sealing never uses it (broker-only path in keyring.ts).
 *
 * Crash contract (chaos-proven in ci chaos harness, SIGKILL at
 * every transaction boundary against real PostgreSQL 18):
 *   Tx A claim+journal commit -> broker open/verify/pepper-candidates/
 *   seal/verify (no DB tx held) -> Tx B CAS update + journal
 *   state commit atomically. A kill anywhere leaves each row
 *   either fully old (journal claimed/cas_miss, re-driven next
 *   run) or fully new (journal done/duplicate_hash). Nothing is
 *   overwritten unverified: a row that does not open, or whose
 *   stored hash is not one of the dual-lookup candidates for the
 *   opened plaintext, aborts the run with the row untouched.
 *
 * Idempotent: rows already kr2.v2.s1 are skipped; a rerun after
 * a kill re-drives claimed rows (CAS still matches the old
 * ciphertext); a rerun after completion migrates 0.
 *
 * DRAFT: runs only against the fixture schema in schema.sql and
 * refuses without KEYRING_SWEEP_CONFIRM. Production wiring
 * (profile_subscribers, rout_subscriber_join dual-lookup,
 * journal migration) is a separate reviewed change + akkoord.
 * Counts only on stdout; never plaintext, hash preimage or key
 * material.
 *
 * Usage: bun tools/keyring-sweep/sweep.ts [sweep|verify]
 * Env: DATABASE_URL, ROUT_KEYRING_KR2_SEALING=1,
 *      ROUT_KEY_BROKER_KR2_SOCKET, ROUT_KEY_BROKER_EPOCH,
 *      KEYRING_SWEEP_CONFIRM=fixture-or-approved-sweep,
 *      KEYRING_SWEEP_ID (uuid, optional), KEYRING_SWEEP_BATCH.
 *      KEYRING_SWEEP_KILL_AT (chaos harness only): SIGKILL self
 *      at the named boundary.
 */
import { createHash, randomUUID } from "node:crypto";
import postgres from "postgres";
import {
  openWithKeyring,
  pepperedHashCandidates,
  readKeyring,
  rewrapWithKeyring,
} from "../../src/lib/crypto/keyring.ts";

const PURPOSE = { label: "rout-subscriber-aes" };
const HASH_LABEL = "rout-subscriber-hash";
const SLOT = "SUBSCRIBER_ENCRYPTION_KEY";
const SCHEMA = "keyring_sweep_fixture";

const mode = process.argv[2] ?? "sweep";
if (mode !== "sweep" && mode !== "verify") throw new Error(`unknown mode ${mode}`);
if (process.env["KEYRING_SWEEP_CONFIRM"] !== "fixture-or-approved-sweep") {
  throw new Error("refusing: KEYRING_SWEEP_CONFIRM not set");
}
const databaseUrl = process.env["DATABASE_URL"];
if (!databaseUrl) throw new Error("DATABASE_URL required");
const sweepId = process.env["KEYRING_SWEEP_ID"] ?? randomUUID();
const batchSize = Number(process.env["KEYRING_SWEEP_BATCH"] ?? "16");
if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 500) {
  throw new Error("KEYRING_SWEEP_BATCH invalid");
}

const ring = readKeyring(SLOT, process.env);
if (!ring || !ring.broker || !ring.materials["v1"] || !ring.materials["v2"]) {
  // Window ring or nothing: legacy rows need v1 material to
  // open, s1 reseal goes through the broker, pepper candidates
  // come from the broker op (no env-pepper fallback). A broker-only ring
  // cannot open the legacy population this sweep migrates;
  // refusing upfront beats aborting on the first row.
  throw new Error("window keyring required (gate on, broker socket+epoch, current+previous material)");
}

const sql = postgres(databaseUrl, { max: 1, onnotice: () => {} });
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const aad = (owner: string, space: string) => `subscriber:${owner}:${space}`;

let killFired = false;
function killAt(point: string) {
  if (!killFired && process.env["KEYRING_SWEEP_KILL_AT"] === point) {
    killFired = true;
    console.log(JSON.stringify({ kill_at: point }));
    process.kill(process.pid, "SIGKILL");
  }
}

interface Row {
  journal_old_ct_sha256?: string;
  id: string;
  owner_user_id: string;
  space: string;
  email_hash: string;
  email_ciphertext: string;
  email_iv: string;
  status: string;
}

const counts = {
  claimed: 0, migrated: 0, cas_miss: 0, duplicate_hash: 0,
  skipped_current: 0, skipped_empty: 0, verified: 0, hash_blocked: 0,
};

const casMissThisRun = new Set<string>();
async function claimBatch(): Promise<Row[]> {
  const rows = await sql.begin(async (tx) => {
    const claimed = await tx<Row[]>`
      select id, owner_user_id, space, email_hash, email_ciphertext, email_iv, status
        from ${tx(SCHEMA)}.sweep_rows
       where email_ciphertext <> ''
         and email_ciphertext not like 'kr2.v2.s1.%'
         and id <> all(${[...casMissThisRun]}::uuid[])
       order by id
       limit ${batchSize}
         for update skip locked`;
    for (const row of claimed) {
      // A claimed journal row keeps its ORIGINAL old_ct hash on
      // re-drive: refreshing it here would erase the evidence
      // that the row changed under the sweep (CAS-miss). Only a
      // cas_miss journal re-claims against the current value.
      const [journal] = await tx<{ old_ct_sha256: string }[]>`
        insert into ${tx(SCHEMA)}.keyring_sweep_journal
          (sweep_id, row_id, old_ct_sha256, state)
        values (${sweepId}, ${row.id}, ${sha256(row.email_ciphertext)}, 'claimed')
        on conflict (sweep_id, row_id) do update
          set old_ct_sha256 = case
                when ${tx(SCHEMA)}.keyring_sweep_journal.state = 'cas_miss'
                then excluded.old_ct_sha256
                else ${tx(SCHEMA)}.keyring_sweep_journal.old_ct_sha256 end,
              state = 'claimed', new_ct_sha256 = null,
              hash_migrated = false, updated_at = now()
          where ${tx(SCHEMA)}.keyring_sweep_journal.state in ('claimed', 'cas_miss')
        returning old_ct_sha256`;
      row.journal_old_ct_sha256 = journal?.old_ct_sha256;
    }
    return claimed;
  });
  counts.claimed += rows.length;
  if (rows.length > 0) killAt("after_claim_commit");
  return rows;
}

async function markJournal(rowId: string, state: string) {
  await sql`
    update ${sql(SCHEMA)}.keyring_sweep_journal
       set state = ${state}, updated_at = now()
     where sweep_id = ${sweepId} and row_id = ${rowId}`;
}

async function sweepRow(claimed: Row): Promise<void> {
  const [row] = await sql<Row[]>`
    select id, owner_user_id, space, email_hash, email_ciphertext, email_iv, status
      from ${sql(SCHEMA)}.sweep_rows where id = ${claimed.id}`;
  if (!row) { counts.cas_miss += 1; casMissThisRun.add(claimed.id); await markJournal(claimed.id, "cas_miss"); return; }
  if (sha256(row.email_ciphertext) !==
      (claimed.journal_old_ct_sha256 ?? sha256(claimed.email_ciphertext))) {
    // Changed under the sweep since claim: never overwrite.
    counts.cas_miss += 1;
    casMissThisRun.add(row.id);
    await markJournal(row.id, "cas_miss");
    return;
  }
  const opened = await openWithKeyring(
    ring, PURPOSE, aad(row.owner_user_id, row.space),
    row.email_ciphertext, row.email_iv,
  );
  if (!opened) {
    console.log(JSON.stringify({ abort: "row_does_not_open", row_id: row.id, ...counts }));
    process.exit(2);
  }
  killAt("after_broker_open");
  const candidates = await pepperedHashCandidates(
    ring, HASH_LABEL, opened.plaintext.trim().toLowerCase(),
  );
  if (!candidates.some((c) => c.hash === row.email_hash)) {
    console.log(JSON.stringify({ abort: "hash_not_in_dual_lookup_candidates", row_id: row.id, ...counts }));
    process.exit(3);
  }
  killAt("after_blind_index");
  const rewrapped = await rewrapWithKeyring(
    ring, PURPOSE, aad(row.owner_user_id, row.space),
    row.email_ciphertext, row.email_iv,
  );
  if (!rewrapped || !rewrapped.ciphertext.startsWith("kr2.v2.s1.")) {
    console.log(JSON.stringify({ abort: "rewrap_failed", row_id: row.id, ...counts }));
    process.exit(2);
  }
  killAt("after_broker_seal");
  const verify = await openWithKeyring(
    ring, PURPOSE, aad(row.owner_user_id, row.space),
    rewrapped.ciphertext, rewrapped.iv,
  );
  if (!verify || verify.plaintext !== opened.plaintext) {
    console.log(JSON.stringify({ abort: "verify_new_failed", row_id: row.id, ...counts }));
    process.exit(2);
  }
  killAt("after_verify_new");
  killAt("before_cas_tx");
  const currentHash = candidates[0]!.hash;
  const outcome = await sql.begin(async (tx) => {
    const updated = await tx`
      update ${tx(SCHEMA)}.sweep_rows
         set email_ciphertext = ${rewrapped.ciphertext}, email_iv = ${rewrapped.iv}
       where id = ${row.id}
         and email_ciphertext = ${row.email_ciphertext}
         and email_iv = ${row.email_iv}`;
    if (updated.count !== 1) {
      await tx`
        update ${tx(SCHEMA)}.keyring_sweep_journal
           set state = 'cas_miss', updated_at = now()
         where sweep_id = ${sweepId} and row_id = ${row.id}`;
      killAt("inside_cas_tx");
      return "cas_miss" as const;
    }
    let hashMigrated = row.email_hash === currentHash;
    if (!hashMigrated) {
      try {
        await tx.savepoint(async (sp) => {
          await sp`
            update ${sp(SCHEMA)}.sweep_rows
               set email_hash = ${currentHash}
             where id = ${row.id} and email_hash = ${row.email_hash}`;
        });
        hashMigrated = true;
      } catch (err) {
        // Unique (owner, space, email_hash): the same person
        // already exists under the current hash. Ciphertext
        // migration stands; hash stays, journal records the
        // block so the rotation window cannot close silently.
        if ((err as { code?: string }).code !== "23505") throw err;
      }
    }
    await tx`
      update ${tx(SCHEMA)}.keyring_sweep_journal
         set state = ${hashMigrated ? "done" : "duplicate_hash"},
             new_ct_sha256 = ${sha256(rewrapped.ciphertext)},
             hash_migrated = ${hashMigrated}, updated_at = now()
       where sweep_id = ${sweepId} and row_id = ${row.id}`;
    killAt("inside_cas_tx");
    return hashMigrated ? ("done" as const) : ("duplicate_hash" as const);
  });
  killAt("after_cas_commit");
  if (outcome === "cas_miss") { counts.cas_miss += 1; casMissThisRun.add(row.id); }
  else {
    counts.migrated += 1;
    if (outcome === "duplicate_hash") counts.duplicate_hash += 1;
  }
  if (counts.migrated + counts.cas_miss === 1) killAt("mid_batch_between_rows");
}

async function verifyAll(): Promise<number> {
  const rows = await sql<Row[]>`
    select id, owner_user_id, space, email_hash, email_ciphertext, email_iv, status
      from ${sql(SCHEMA)}.sweep_rows order by id`;
  let bad = 0;
  for (const row of rows) {
    if (row.email_ciphertext === "") { counts.skipped_empty += 1; continue; }
    const opened = await openWithKeyring(
      ring, PURPOSE, aad(row.owner_user_id, row.space),
      row.email_ciphertext, row.email_iv,
    );
    if (!opened || !row.email_ciphertext.startsWith("kr2.v2.s1.")) { bad += 1; continue; }
    const candidates = await pepperedHashCandidates(
      ring, HASH_LABEL, opened.plaintext.trim().toLowerCase(),
    );
    if (row.email_hash === candidates[0]!.hash) counts.verified += 1;
    else if (candidates.some((c) => c.hash === row.email_hash)) counts.hash_blocked += 1;
    else bad += 1;
    if (counts.verified + counts.hash_blocked + bad === 1) killAt("during_verify");
  }
  return bad;
}

try {
  if (mode === "sweep") {
    for (;;) {
      const batch = await claimBatch();
      if (batch.length === 0) break;
      for (const row of batch) await sweepRow(row);
    }
    const [stats] = await sql<{ current: number; empty: number }[]>`
      select count(*) filter (where email_ciphertext like 'kr2.v2.s1.%')::int as current,
             count(*) filter (where email_ciphertext = '')::int as empty
        from ${sql(SCHEMA)}.sweep_rows`;
    counts.skipped_current = stats!.current;
    counts.skipped_empty = stats!.empty;
    console.log(JSON.stringify({ mode, sweep_id: sweepId, ...counts }));
  } else {
    const bad = await verifyAll();
    console.log(JSON.stringify({ mode, bad, ...counts }));
    if (bad > 0 || counts.hash_blocked > 0) process.exit(4);
  }
} finally {
  await sql.end({ timeout: 5 });
}
