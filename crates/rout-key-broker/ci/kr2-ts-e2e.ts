/**
 * Real TypeScript <-> compiled Rust Key-Broker e2e over live Unix
 * sockets. Uses the production keyring APIs
 * (src/lib/crypto/keyring.ts + keyring-broker.server.ts from
 * PR #345, stacked under this PR) against the musl broker binary
 * built in the same CI job. Ephemeral synthetic material only;
 * no production key, socket or host is touched.
 *
 * Proves: broker-only seal/open (0 raw key bytes in V8, ring
 * carries no material), broker CSPRNG nonces, tamper/swap/
 * allowlist negatives, golden-vector open through the RPC,
 * blind-index (0x15) + pepper-candidates (0x16) typed ops with
 * broker-side normalization and byte-identical legacy HMAC,
 * kind/opcode mismatch + invalid-shape negatives, fail-closed
 * without broker (no env-pepper fallback),
 * rewrap v1 -> v2, epoch rollback refusal, bulk breaker trip +
 * zone isolation + reset on epoch advance, SO_PEERCRED deny,
 * framing refusals, and throw-without-broker.
 *
 * Usage: bun ci/kr2-ts-e2e.ts <path-to-rout-key-broker>
 */
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  blindIndexWithKeyring,
  KR2_S1_REQUIRES_RUST_KEY_BROKER,
  pepperedHashCandidates,
  openWithContext,
  openWithKeyring,
  readKeyring,
  rewrapWithKeyring,
  sealWithContext,
  sealWithKeyring,
  type Keyring,
  type KeyringContext,
  type KeyringContextPurpose,
} from "../../../src/lib/crypto/keyring.ts";

const BROKER = process.argv[2];
if (!BROKER) throw new Error("usage: kr2-ts-e2e.ts <rout-key-broker>");
const uid = process.getuid!();
const enc = new TextEncoder();

let passes = 0;
function check(cond: unknown, label: string): asserts cond {
  if (!cond) throw new Error(`FAIL ${label}`);
  passes += 1;
  console.log(`PASS ${label}`);
}
async function throwsWith(fn: () => Promise<unknown>, needle: string, label: string) {
  try {
    await fn();
  } catch (err) {
    check(String((err as Error).message).includes(needle), `${label} (threw ${(err as Error).message})`);
    return;
  }
  throw new Error(`FAIL ${label}: did not throw`);
}

/* Provisioning bundle (synthetic golden-vector material). */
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
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const V1 = "1".repeat(48);
const V2 = "2".repeat(48);
const slotFree = (name: string, prefix: string) => cat([
  lp(name), lp("rout-subscriber-aes"), new Uint8Array([1, 2]),
  lp(V2), lp(V1), lp(prefix),
]);
const slotPepper = (name: string) => cat([
  lp(name), lp("rout-subscriber-hash"), new Uint8Array([3, 2]),
  lp(V2), lp(V1),
]);
const slotBlind = (name: string) => cat([
  lp(name), lp("rout-subscriber-blind"), new Uint8Array([4, 2]),
  lp(V2), lp(V1), lp("subscribers"), lp("email_hash"),
  new Uint8Array([1]), // EmailV1 normalization, broker-side
]);
const slotCtx = (name: string, padding: number) => {
  const schema = new Uint8Array(4);
  new DataView(schema.buffer).setUint32(0, 1);
  return cat([
    lp(name), lp("rout-subscriber-aes"), new Uint8Array([2, 2]),
    lp(V2), lp(V1), new Uint8Array([padding]), schema,
    lp("subscribers"), lp("email_enc"),
  ]);
};
function provisioning(): Uint8Array {
  const seeds = new Uint8Array(128);
  crypto.getRandomValues(seeds);
  const slots = [
    slotFree("SUBSCRIBER_ENCRYPTION_KEY", "subscriber:"),
    slotCtx("SUBSCRIBER_EMAIL_CTX", 1),
    slotCtx("SUBSCRIBER_EMAIL_CTX_FIXED", 2),
    slotPepper("SUBSCRIBER_ENCRYPTION_KEY_PEPPER"),
    slotBlind("SUBSCRIBER_ENCRYPTION_KEY_BLIND"),
  ];
  const body = cat([
    enc.encode("RKB2PROV"), lp(seeds), new Uint8Array([slots.length]), ...slots,
  ]);
  const out = new Uint8Array(4 + body.length);
  new DataView(out.buffer).setUint32(0, body.length);
  out.set(body, 4);
  return out;
}

const allRunning: Running[] = [];
interface Running {
  proc: ChildProcess;
  runtime: string;
  dir: string;
  stderr: () => string;
}

async function startBroker(extra: string[] = []): Promise<Running> {
  const dir = mkdtempSync(join(tmpdir(), "kr2-ts-e2e-"));
  const runtime = join(dir, "run");
  const proc = spawn(BROKER, [
    "--runtime-dir", runtime, "--expect-uid", String(uid), "--epoch", "1", ...extra,
  ], { stdio: ["pipe", "pipe", "pipe"] });
  let err = "";
  proc.stderr!.on("data", (chunk: Buffer) => { err += chunk.toString(); });
  proc.stdin!.end(provisioning());
  const ready = await new Promise<string>((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error(`broker READY timeout: ${err}`)), 10_000);
    proc.stdout!.on("data", (chunk: Buffer) => {
      buf += chunk.toString();
      const line = buf.split("\n")[0]!;
      if (line.startsWith("READY ")) {
        clearTimeout(timer);
        resolve(line);
      }
    });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`broker exited ${code}: ${err}`));
    });
  });
  check(ready.includes("kr2_slots=5"), `broker READY with 5 kr2 slots (${ready.split(" ").slice(0, 2).join(" ")})`);
  // READY is printed BEFORE lockdown() applies Landlock+seccomp;
  // an RPC raced into that window can be reset when lockdown
  // completes/fails. Wait for the lockdown marker (bounded), and
  // surface broker stderr if it exits instead: a bare truncated
  // response hides the real cause.
  const lockDeadline = Date.now() + 10_000;
  while (!err.includes("seccomp_ok")) {
    if (proc.exitCode !== null) {
      throw new Error(`broker exited ${proc.exitCode} during lockdown: ${err}`);
    }
    if (Date.now() > lockDeadline) {
      throw new Error(`broker lockdown timeout: ${err}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  const running = { proc, runtime, dir, stderr: () => err };
  allRunning.push(running);
  return running;
}

function stopBroker(running: Running) {
  running.proc.kill("SIGTERM");
  rmSync(running.dir, { recursive: true, force: true });
}

function brokerRing(running: Running, slot: string, epoch = 1): Keyring {
  const ring = readKeyring(slot, {
    ROUT_KEYRING_KR2_SEALING: "1",
    ROUT_KEY_BROKER_KR2_SOCKET: join(running.runtime, "kr2.sock"),
    ROUT_KEY_BROKER_EPOCH: String(epoch),
  });
  if (!ring) throw new Error("broker ring null");
  return ring;
}

/** Raw frame v2 call for admin/status/framing legs. */
function rawCall(socketPath: string, data: Uint8Array): Promise<{ status: number; payload: Uint8Array }> {
  return new Promise((resolve, reject) => {
    const socket = connect(socketPath);
    const chunks: Uint8Array[] = [];
    socket.setTimeout(5000, () => reject(new Error("raw call timeout")));
    socket.on("error", reject);
    socket.on("connect", () => socket.write(data));
    socket.on("data", (chunk: Buffer) => {
      chunks.push(new Uint8Array(chunk));
      const all = cat(chunks);
      if (all.length < 4) return;
      const frameLen = new DataView(all.buffer, all.byteOffset).getUint32(0);
      if (all.length < 4 + frameLen) return;
      if (all.length !== 4 + frameLen) {
        reject(new Error(`raw response frame invalid: ${all.length} vs ${frameLen}`));
        return;
      }
      socket.destroy();
      resolve({ status: all[4]!, payload: all.subarray(5) });
    });
    socket.on("end", () => reject(new Error("raw response truncated")));
  });
}
function frame(opcode: number, epoch: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + 14 + payload.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, 14 + payload.length);
  out.set(enc.encode("RKB2"), 4);
  out[8] = 2;
  out[9] = opcode;
  view.setBigUint64(10, BigInt(epoch));
  out.set(payload, 18);
  return out;
}
const u64 = (n: number) => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
};

const purpose = { label: "rout-subscriber-aes" };
const AAD = "subscriber:owner-a:root";
const ctx: KeyringContext = {
  schemaVer: 1, table: "subscribers", column: "email_enc",
  rowId: "row-1", subjectId: "owner-a", purpose: "rout-subscriber-aes",
};
const ctxPurpose: KeyringContextPurpose = { label: "rout-subscriber-aes", padding: "padme" };
const fixedPurpose: KeyringContextPurpose = { label: "rout-subscriber-aes", padding: "fixed" };

async function main() {
  // Throw without broker, before any socket exists.
  const noBroker = readKeyring("SUBSCRIBER_ENCRYPTION_KEY", {
    SUBSCRIBER_ENCRYPTION_KEY: V2,
    SUBSCRIBER_ENCRYPTION_KEY_PREVIOUS: V1,
    ROUT_KEYRING_KR2_SEALING: "1",
  })!;
  await throwsWith(
    () => sealWithKeyring(noBroker, purpose, AAD, "ann@example.org"),
    KR2_S1_REQUIRES_RUST_KEY_BROKER, "seal without broker throws",
  );
  // Gate on + env material + no broker: pepper/blind throw hard,
  // never an env-pepper HMAC fallback in V8.
  await throwsWith(
    () => pepperedHashCandidates(noBroker, "rout-subscriber-hash", "ann@example.org"),
    "kr2_pepper_requires_rust_key_broker", "pepper without broker throws (no env fallback)",
  );
  await throwsWith(
    () => blindIndexWithKeyring(noBroker, "rout-subscriber-blind", "ann@example.org"),
    "kr2_blind_index_requires_rust_key_broker", "blind index without broker throws",
  );
  // Gate OFF + env material + no broker: pepper still throws.
  // No runtime env-HMAC rollback path exists; rollback is
  // deploy-level (previous generation).
  const gateOff = readKeyring("SUBSCRIBER_ENCRYPTION_KEY", {
    SUBSCRIBER_ENCRYPTION_KEY: V2,
    SUBSCRIBER_ENCRYPTION_KEY_PREVIOUS: V1,
  })!;
  await throwsWith(
    () => pepperedHashCandidates(gateOff, "rout-subscriber-hash", "ann@example.org"),
    "kr2_pepper_requires_rust_key_broker", "pepper gate-off without broker throws (no env-HMAC rollback)",
  );

  const running = await startBroker();
  try {
    const ring = brokerRing(running, "SUBSCRIBER_ENCRYPTION_KEY");
    check(ring.currentKid === null && Object.keys(ring.materials).length === 0,
      "broker-only ring: no material, no guessed kid in V8");

    const sealed = await sealWithKeyring(ring, purpose, AAD, "ann@example.org");
    check(sealed.kid === "v2" && sealed.ciphertext.startsWith("kr2.v2.s1."),
      "free-form seal via broker");
    check(await openWithKeyring(ring, purpose, AAD, sealed.ciphertext, sealed.iv)
      .then((o) => o?.plaintext === "ann@example.org" && o.kid === "v2" && !o.needsRewrap),
      "free-form open via broker");

    const sealed2 = await sealWithKeyring(ring, purpose, AAD, "ann@example.org");
    check(sealed2.iv !== sealed.iv && sealed2.ciphertext !== sealed.ciphertext,
      "broker CSPRNG nonce: same tuple seals differently");

    // Tamper / swap / allowlist.
    const body = Uint8Array.from(
      atob(sealed.ciphertext.split(".s1.")[1]!), (c) => c.charCodeAt(0));
    body[0] ^= 1;
    let tampered = "";
    for (const b of body) tampered += String.fromCharCode(b);
    check(await openWithKeyring(ring, purpose, AAD,
      `kr2.v2.s1.${btoa(tampered)}`, sealed.iv) === null,
      "tampered ciphertext opens null");
    check(await openWithKeyring(ring, purpose, "subscriber:owner-b:root",
      sealed.ciphertext, sealed.iv) === null, "AAD swap opens null");
    check(await openWithKeyring(ring, { label: "other-purpose" }, AAD,
      sealed.ciphertext, sealed.iv) === null, "non-allowlisted purpose opens null");
    await throwsWith(
      () => sealWithKeyring(ring, purpose, "admin:owner-a:root", "x"),
      "kr2_broker_seal_refused_status_9", "AAD outside allowlisted prefix seal throws");

    // Golden vectors open through the RPC (independent Python
    // generation, synthetic material provisioned above).
    const vectors = JSON.parse(readFileSync(
      join(import.meta.dirname, "../../../src/lib/crypto/keyring-vectors.json"), "utf8",
    )) as { vectors: Record<string, string>[] };
    for (const v of vectors.vectors) {
      const opened = v["kind"] === "context"
        ? await openWithContext(
            brokerRing(running, v["padding"] === "fixed"
              ? "SUBSCRIBER_EMAIL_CTX_FIXED" : "SUBSCRIBER_EMAIL_CTX"),
            { label: v["purpose_label"]!, padding: v["padding"] as "padme" | "fixed" },
            JSON.parse(JSON.stringify({
              schemaVer: 1, table: "subscribers", column: "email_enc",
              rowId: "row-1", subjectId: "owner-a", purpose: "rout-subscriber-aes",
            })),
            v["ciphertext"]!, v["iv"]!)
        : await openWithKeyring(ring, { label: v["purpose_label"]! },
            v["aad"]!, v["ciphertext"]!, v["iv"]!);
      check(opened?.plaintext === v["plaintext_utf8"] && opened.kid === v["kid"],
        `golden vector ${v["name"]} opens via broker RPC`);
      if (v["name"] === "free-form-v1-empty") {
        check(opened.needsRewrap === true, "v1 vector reports needsRewrap");
        const rewrapped = await rewrapWithKeyring(
          ring, purpose, v["aad"]!, v["ciphertext"]!, v["iv"]!);
        check(rewrapped?.kid === "v2"
          && (await openWithKeyring(ring, purpose, v["aad"]!,
            rewrapped.ciphertext, rewrapped.iv))?.plaintext === "",
          "rewrap v1 -> v2 via broker, reopened");
      }
    }

    // Context seal/open, swaps, fixed bucket size.
    const ctxRing = brokerRing(running, "SUBSCRIBER_EMAIL_CTX");
    const ctxSealed = await sealWithContext(ctxRing, ctxPurpose, ctx, "ann@example.org");
    check(ctxSealed?.kid === "v2", "context seal via broker");
    check((await openWithContext(ctxRing, ctxPurpose, ctx,
      ctxSealed!.ciphertext, ctxSealed!.iv))?.plaintext === "ann@example.org",
      "context open via broker");
    check(await openWithContext(ctxRing, ctxPurpose, { ...ctx, rowId: "row-2" },
      ctxSealed!.ciphertext, ctxSealed!.iv) === null, "context row swap opens null");
    check(await openWithContext(ctxRing, ctxPurpose, { ...ctx, table: "members" },
      ctxSealed!.ciphertext, ctxSealed!.iv) === null,
      "context table outside template opens null");
    check(await openWithKeyring(ring, purpose, AAD,
      ctxSealed!.ciphertext, ctxSealed!.iv) === null,
      "context seal does not open free-form");
    const fixedRing = brokerRing(running, "SUBSCRIBER_EMAIL_CTX_FIXED");
    const fixedSealed = await sealWithContext(fixedRing, fixedPurpose, ctx, "ann@example.org");
    const fixedBodyLen = atob(fixedSealed!.ciphertext.split(".")[3]!).length;
    check(fixedBodyLen === 256 + 16 + 32, "fixed bucket ciphertext size exact");


    // Blind index + pepper candidates via typed RPC (broker-only
    // ring: 0 raw pepper/key bytes in V8 on this path).
    const pepper = await pepperedHashCandidates(
      ring, "rout-subscriber-hash", "ann@example.org");
    check(pepper.map((c) => c.kid).join(",") === "v2,v1",
      "pepper candidates current-first via broker");
    // Byte-identical to the legacy TS construction, computed
    // independently here from the synthetic fixture material.
    for (const [kid, material] of [["v2", V2], ["v1", V1]] as const) {
      const key = await crypto.subtle.importKey(
        "raw", enc.encode(`rout-subscriber-hash-${kid}:${material}`),
        { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const sig = await crypto.subtle.sign(
        "HMAC", key, enc.encode("ann@example.org"));
      const legacy = [...new Uint8Array(sig)]
        .map((b) => b.toString(16).padStart(2, "0")).join("");
      check(pepper.find((c) => c.kid === kid)?.hash === legacy,
        `pepper ${kid} byte-identical to legacy TS HMAC`);
    }
    const blind = await blindIndexWithKeyring(
      ring, "rout-subscriber-blind", "ann@example.org");
    check(blind.kid === "v2" && /^[0-9a-f]{64}$/.test(blind.indexHex),
      "blind index via broker (kid + 32-byte hex)");
    const blindNorm = await blindIndexWithKeyring(
      ring, "rout-subscriber-blind", "  Ann@Example.ORG ");
    check(blindNorm.indexHex === blind.indexHex,
      "blind normalization inside broker (trim + ASCII lowercase)");
    const blindOther = await blindIndexWithKeyring(
      ring, "rout-subscriber-blind", "bob@example.org");
    check(blindOther.indexHex !== blind.indexHex,
      "blind index differs per value");
    check(blind.indexHex !== pepper[0]!.hash,
      "blind index is not the pepper hash (domain separation)");
    // Negatives: wrong purpose, kind/opcode mismatch both ways,
    // invalid email shape -- all throw, none returns a fallback.
    await throwsWith(
      () => pepperedHashCandidates(ring, "other-label", "ann@example.org"),
      "kr2_broker_index_refused_status_9", "pepper wrong purpose refused (allowlist)");
    await throwsWith(
      () => pepperedHashCandidates(
        ring, "rout-subscriber-aes", "ann@example.org",
        { brokerSlot: "SUBSCRIBER_ENCRYPTION_KEY" }),
      "kr2_broker_index_refused_status_9", "seal slot probed as pepper refused (kind mismatch)");
    await throwsWith(
      () => blindIndexWithKeyring(
        ring, "rout-subscriber-hash", "ann@example.org",
        { brokerSlot: "SUBSCRIBER_ENCRYPTION_KEY_PEPPER" }),
      "kr2_broker_index_refused_status_9", "pepper slot probed as blind refused (kind mismatch)");
    await throwsWith(
      () => blindIndexWithKeyring(ring, "rout-subscriber-blind", "not-an-email"),
      "kr2_broker_index_refused_status_6", "blind invalid email shape refused");
    await throwsWith(
      () => blindIndexWithKeyring(ring, "rout-subscriber-blind", ""),
      "kr2_broker_value_empty", "blind empty value refused client-side");

    // Framing refusals over the raw socket.
    const kr2Sock = join(running.runtime, "kr2.sock");
    const oversize = new Uint8Array(4);
    new DataView(oversize.buffer).setUint32(0, 131_073);
    check((await rawCall(kr2Sock, oversize)).status === 1,
      "oversize frame prefix refused from prefix alone");
    check((await rawCall(kr2Sock, cat([frame(0x7f, 1, new Uint8Array()), new Uint8Array([0])]))).status === 1,
      "trailing byte after frame refused");
    check((await rawCall(kr2Sock, frame(0x7f, 1, new Uint8Array()))).status === 0,
      "kr2 status after framing negatives");

    // Epoch advance: stale-epoch TS caller refuses, rollback
    // refuses, new-epoch caller works.
    const adminSock = join(running.runtime, "admin.sock");
    check((await rawCall(adminSock, frame(0x01, 1, u64(2)))).status === 0,
      "admin epoch advance 1 -> 2");
    await throwsWith(
      () => sealWithKeyring(ring, purpose, AAD, "ann@example.org"),
      "kr2_broker_seal_refused_status_2", "stale-epoch seal throws (rollback gate)");
    check((await rawCall(adminSock, frame(0x01, 2, u64(1)))).status === 7,
      "epoch rollback refused");
    const ring2 = brokerRing(running, "SUBSCRIBER_ENCRYPTION_KEY", 2);
    check((await sealWithKeyring(ring2, purpose, AAD, "ann@example.org")).kid === "v2",
      "new-epoch seal works");
  } finally {
    stopBroker(running);
  }

  // Bulk breaker: trip, lock, zone isolation, reset on advance.
  const limited = await startBroker(["--breaker-max", "3"]);
  try {
    const ring = brokerRing(limited, "SUBSCRIBER_ENCRYPTION_KEY");
    for (let i = 0; i < 3; i++) {
      await sealWithKeyring(ring, purpose, AAD, "ann@example.org");
    }
    check(true, "breaker budget: 3 seals within cap");
    await throwsWith(
      () => sealWithKeyring(ring, purpose, AAD, "ann@example.org"),
      "kr2_broker_seal_refused_status_4", "bulk breaker trips and locks kr2 zone");
    const status = await rawCall(
      join(limited.runtime, "kr2.sock"), frame(0x7f, 1, new Uint8Array()));
    check(status.status === 0 && status.payload[8] === 1,
      "kr2 status reports tripped breaker");
    check((await rawCall(
      join(limited.runtime, "identity.sock"), frame(0x7f, 1, new Uint8Array()))).status === 0,
      "other zone unaffected by kr2 breaker");
    check((await rawCall(
      join(limited.runtime, "admin.sock"), frame(0x01, 1, u64(2)))).status === 0,
      "epoch advance resets breaker");
    check((await sealWithKeyring(
      brokerRing(limited, "SUBSCRIBER_ENCRYPTION_KEY", 2),
      purpose, AAD, "ann@example.org")).kid === "v2",
      "seal works after breaker reset");
  } finally {
    stopBroker(limited);
  }

  // SO_PEERCRED deny on the kr2 socket.
  const denied = await startBroker(["--peer-uid", "kr2=999999"]);
  try {
    const ring = brokerRing(denied, "SUBSCRIBER_ENCRYPTION_KEY");
    await throwsWith(
      () => sealWithKeyring(ring, purpose, AAD, "ann@example.org"),
      "kr2_broker_seal_refused_status_5", "SO_PEERCRED wrong-uid peer denied");
  } finally {
    stopBroker(denied);
  }

  console.log(`KR2 TS E2E ALL PASS (${passes} checks)`);
}

try {
  await main();
} catch (err) {
  for (const running of allRunning) {
    console.error(`broker stderr (exit=${running.proc.exitCode}): ${running.stderr()}`);
  }
  throw err;
}
