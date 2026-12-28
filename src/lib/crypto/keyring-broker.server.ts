/**
 * Typed client for the Rust Key-Broker kr2 zone
 * (crates/rout-key-broker, PR #347 stacked on this PR).
 *
 * Wire protocol v2 (binary, canonical, no JSON): exactly one frame
 * per Unix-socket connection; the broker answers and closes.
 *
 *   request  = u32be(frame_len) || "RKB2" || u8(version=2)
 *              || u8(opcode) || u64be(epoch) || payload
 *   response = u32be(frame_len) || u8(status) || payload
 *   payload  = fixed-schema sequence of lp fields
 *              (lp(x) = u32be(len) || x), exact field count per
 *              opcode, per-field caps, no trailing bytes.
 *
 * frame_len counts everything after the length prefix and is
 * capped at 128 KiB on both sides; the cap is enforced from the
 * 4-byte prefix before the body is read or allocated.
 *
 * Hard rules this client exists to enforce:
 * - kr2 suite s1 seal AND open run only in the Rust broker
 *   (hardware AES). This module never sees key material and never
 *   chooses a nonce: no API here accepts either, the broker draws
 *   the nonce from the OS CSPRNG and holds material in its
 *   mlock'ed, dumpable=0 key page. 0 raw key bytes in V8 on the
 *   s1 path.
 * - The broker allowlists (slot, purpose, context template /
 *   free-form AAD prefix) from its provisioning bundle; this
 *   client only names a slot and typed fields. A compromised app
 *   process gets a breaker-limited, epoch-gated seal/open oracle
 *   for allowlisted columns, never key bytes.
 * - Blind index (0x15) and legacy pepper candidates (0x16) are
 *   typed ops on their own allowlisted slots: the caller names
 *   slot + purpose + value only. There is no field for material,
 *   a hash label, a table/column or a normalization override --
 *   the provisioning bundle fixes those per slot, normalization
 *   runs inside the broker, and 0 raw pepper/key bytes enter V8.
 *   Neither op has an in-process fallback: without a broker they
 *   throw, never an env-pepper HMAC.
 * - Fail closed: no broker config, partial config, unreachable
 *   socket, framing violation, epoch mismatch or breaker trip all
 *   throw. Only an authenticated-open mismatch (tamper / swap /
 *   wrong context, broker status 8/9) maps to `null` on the open
 *   APIs, preserving the keyring "null = does not verify"
 *   contract without hiding operational failures as tampering.
 */
import { connect } from "node:net";

export type Kr2Kid = "v1" | "v2";

export interface Kr2BrokerConfig {
  /** Absolute path of the broker kr2 zone socket. */
  socketPath: string;
  /** Pinned monotone epoch; never auto-discovered (rollback gate). */
  epoch: number;
  /** Per-call deadline; default 2000 ms. */
  timeoutMs?: number;
}

export interface Kr2BrokerSealed {
  ciphertext: string;
  iv: string;
  kid: Kr2Kid;
}

export interface Kr2BrokerOpened {
  plaintext: string;
  kid: Kr2Kid;
  needsRewrap: boolean;
}

export const KR2_BROKER_MAX_FRAME = 131_072;

const MAGIC = new Uint8Array([0x52, 0x4b, 0x42, 0x32]); // "RKB2"
const VERSION = 2;
const OP_SEAL_FREE = 0x11;
const OP_OPEN_FREE = 0x12;
const OP_SEAL_CONTEXT = 0x13;
const OP_OPEN_CONTEXT = 0x14;
const OP_BLIND_INDEX = 0x15;
const OP_PEPPER_CANDIDATES = 0x16;

/** Broker status codes (see crates/rout-key-broker/src/main.rs). */
export const KR2_BROKER_STATUS = {
  ok: 0,
  framing: 1,
  epoch: 2,
  unknownOp: 3,
  breaker: 4,
  peerDenied: 5,
  invalid: 6,
  epochAdvance: 7,
  cryptoMismatch: 8,
  allowlist: 9,
  internal: 10,
  busy: 11,
} as const;

export class Kr2BrokerError extends Error {
  readonly status: number | null;
  constructor(message: string, status: number | null = null) {
    super(message);
    this.name = "Kr2BrokerError";
    this.status = status;
  }
}

const enc = new TextEncoder();
const strictDec = new TextDecoder("utf-8", { fatal: true });

function field(value: string | Uint8Array, cap: number, what: string): Uint8Array {
  const bytes = typeof value === "string" ? enc.encode(value) : value;
  if (bytes.length > cap) throw new Kr2BrokerError(`kr2_broker_${what}_too_large`);
  return bytes;
}

function textField(value: string, cap: number, what: string, allowEmpty = false): Uint8Array {
  if (!allowEmpty && value.length === 0) throw new Kr2BrokerError(`kr2_broker_${what}_empty`);
  if (value.includes("\0")) throw new Kr2BrokerError(`kr2_broker_${what}_nul`);
  return field(value, cap, what);
}

export function validateKr2BrokerConfig(
  config: Kr2BrokerConfig,
): Kr2BrokerConfig & { timeoutMs: number } {
  if (
    !config.socketPath.startsWith("/") ||
    config.socketPath.includes("\0") ||
    enc.encode(config.socketPath).length >= 108
  ) {
    throw new Kr2BrokerError("kr2_broker_socket_path_invalid");
  }
  if (!Number.isSafeInteger(config.epoch) || config.epoch < 1) {
    throw new Kr2BrokerError("kr2_broker_epoch_invalid");
  }
  const timeoutMs = config.timeoutMs ?? 2000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 50 || timeoutMs > 30_000) {
    throw new Kr2BrokerError("kr2_broker_timeout_invalid");
  }
  return { ...config, timeoutMs };
}

/**
 * Broker config from env: both variables or neither. A partial
 * config is a deployment error and throws instead of silently
 * falling back to any in-process path.
 */
export function readKr2BrokerConfig(
  env: Record<string, string | undefined> = process.env,
): Kr2BrokerConfig | null {
  const socketPath = env["ROUT_KEY_BROKER_KR2_SOCKET"]?.trim();
  const epochRaw = env["ROUT_KEY_BROKER_EPOCH"]?.trim();
  if (!socketPath && !epochRaw) return null;
  if (!socketPath || !epochRaw || !/^[0-9]+$/.test(epochRaw)) {
    throw new Kr2BrokerError("kr2_broker_config_partial_or_invalid");
  }
  return validateKr2BrokerConfig({ socketPath, epoch: Number(epochRaw) });
}

function encodeFrame(opcode: number, epoch: number, fields: Uint8Array[]): Uint8Array {
  const payloadLen = fields.reduce((n, f) => n + 4 + f.length, 0);
  const frameLen = 4 + 1 + 1 + 8 + payloadLen;
  if (frameLen > KR2_BROKER_MAX_FRAME) throw new Kr2BrokerError("kr2_broker_frame_too_large");
  const out = new Uint8Array(4 + frameLen);
  const view = new DataView(out.buffer);
  view.setUint32(0, frameLen);
  out.set(MAGIC, 4);
  out[8] = VERSION;
  out[9] = opcode;
  view.setBigUint64(10, BigInt(epoch));
  let offset = 18;
  for (const f of fields) {
    view.setUint32(offset, f.length);
    out.set(f, offset + 4);
    offset += 4 + f.length;
  }
  return out;
}

function decodeFields(payload: Uint8Array, caps: number[]): Uint8Array[] {
  const fields: Uint8Array[] = [];
  let offset = 0;
  for (const cap of caps) {
    if (offset + 4 > payload.length) throw new Kr2BrokerError("kr2_broker_response_truncated");
    const len = new DataView(payload.buffer, payload.byteOffset + offset).getUint32(0);
    if (len > cap || offset + 4 + len > payload.length) {
      throw new Kr2BrokerError("kr2_broker_response_field_invalid");
    }
    fields.push(payload.subarray(offset + 4, offset + 4 + len));
    offset += 4 + len;
  }
  if (offset !== payload.length) throw new Kr2BrokerError("kr2_broker_response_trailing_bytes");
  return fields;
}

interface BrokerResponse {
  status: number;
  payload: Uint8Array;
}

function callBroker(
  config: Kr2BrokerConfig,
  opcode: number,
  fields: Uint8Array[],
): Promise<BrokerResponse> {
  const cfg = validateKr2BrokerConfig(config);
  const frame = encodeFrame(opcode, cfg.epoch, fields);
  return new Promise((resolve, reject) => {
    const socket = connect(cfg.socketPath);
    const chunks: Uint8Array[] = [];
    let received = 0;
    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };
    socket.setTimeout(cfg.timeoutMs);
    socket.on("timeout", () => fail(new Kr2BrokerError("kr2_broker_timeout")));
    socket.on("error", () => fail(new Kr2BrokerError("kr2_broker_unreachable")));
    socket.on("connect", () => {
      // Exactly one frame; never half-close (some runtimes lose
      // the response on end() over Unix sockets). The broker
      // dispatches on the complete frame, refuses trailing bytes
      // queued behind it, answers and closes.
      socket.write(frame);
    });
    socket.on("data", (chunk: Buffer) => {
      chunks.push(new Uint8Array(chunk));
      received += chunk.length;
      // Cap from the length prefix before buffering a body: a peer
      // announcing an oversize frame is refused at 4 bytes.
      if (received >= 4) {
        const head = concat(chunks, 4);
        const frameLen = new DataView(head.buffer, head.byteOffset).getUint32(0);
        if (frameLen < 1 || frameLen > KR2_BROKER_MAX_FRAME) {
          fail(new Kr2BrokerError("kr2_broker_response_frame_too_large"));
          return;
        }
        if (received > 4 + frameLen) {
          fail(new Kr2BrokerError("kr2_broker_response_trailing_bytes"));
          return;
        }
        if (received === 4 + frameLen) {
          // Complete response frame: resolve without waiting for
          // EOF, then close our side.
          if (settled) return;
          settled = true;
          const all = concat(chunks, received);
          socket.destroy();
          resolve({ status: all[4]!, payload: all.subarray(5) });
        }
      }
    });
    socket.on("end", () => {
      if (settled) return;
      settled = true;
      const all = concat(chunks, received);
      if (all.length < 5) {
        reject(new Kr2BrokerError("kr2_broker_response_truncated"));
        return;
      }
      const frameLen = new DataView(all.buffer, all.byteOffset).getUint32(0);
      if (frameLen < 1 || frameLen > KR2_BROKER_MAX_FRAME || all.length !== 4 + frameLen) {
        reject(new Kr2BrokerError("kr2_broker_response_frame_invalid"));
        return;
      }
      resolve({ status: all[4]!, payload: all.subarray(5) });
    });
  });
}

function concat(chunks: Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    const take = Math.min(chunk.length, total - offset);
    out.set(chunk.subarray(0, take), offset);
    offset += take;
    if (offset >= total) break;
  }
  return out;
}

function parseSealed(payload: Uint8Array): Kr2BrokerSealed {
  const [kidBytes, ctBytes, ivBytes] = decodeFields(payload, [2, 98_304, 64]) as [
    Uint8Array, Uint8Array, Uint8Array,
  ];
  const kid = strictDec.decode(kidBytes);
  if (kid !== "v1" && kid !== "v2") throw new Kr2BrokerError("kr2_broker_response_kid_invalid");
  const ciphertext = strictDec.decode(ctBytes);
  const iv = strictDec.decode(ivBytes);
  if (!ciphertext.startsWith(`kr2.${kid}.s1.`) || !/^[A-Za-z0-9+/]+={0,2}$/.test(ciphertext.slice(10))) {
    throw new Kr2BrokerError("kr2_broker_response_ciphertext_invalid");
  }
  // Canonical base64 nonce, exactly 12 bytes.
  let nonce: Uint8Array;
  try {
    nonce = Uint8Array.from(atob(iv), (c) => c.charCodeAt(0));
  } catch {
    throw new Kr2BrokerError("kr2_broker_response_iv_invalid");
  }
  let roundTrip = "";
  for (const b of nonce) roundTrip += String.fromCharCode(b);
  if (nonce.length !== 12 || btoa(roundTrip) !== iv) {
    throw new Kr2BrokerError("kr2_broker_response_iv_invalid");
  }
  return { ciphertext, iv, kid };
}

function parseOpened(payload: Uint8Array): Kr2BrokerOpened {
  const [kidBytes, ptBytes, rewrapBytes] = decodeFields(payload, [2, 65_536, 1]) as [
    Uint8Array, Uint8Array, Uint8Array,
  ];
  const kid = strictDec.decode(kidBytes);
  if (kid !== "v1" && kid !== "v2") throw new Kr2BrokerError("kr2_broker_response_kid_invalid");
  if (rewrapBytes.length !== 1 || (rewrapBytes[0] !== 0 && rewrapBytes[0] !== 1)) {
    throw new Kr2BrokerError("kr2_broker_response_rewrap_invalid");
  }
  return {
    plaintext: strictDec.decode(ptBytes),
    kid,
    needsRewrap: rewrapBytes[0] === 1,
  };
}

async function seal(
  config: Kr2BrokerConfig,
  opcode: number,
  fields: Uint8Array[],
): Promise<Kr2BrokerSealed> {
  const { status, payload } = await callBroker(config, opcode, fields);
  if (status !== KR2_BROKER_STATUS.ok) {
    throw new Kr2BrokerError(`kr2_broker_seal_refused_status_${status}`, status);
  }
  return parseSealed(payload);
}

async function open(
  config: Kr2BrokerConfig,
  opcode: number,
  fields: Uint8Array[],
): Promise<Kr2BrokerOpened | null> {
  const { status, payload } = await callBroker(config, opcode, fields);
  if (
    status === KR2_BROKER_STATUS.cryptoMismatch ||
    status === KR2_BROKER_STATUS.allowlist
  ) {
    if (payload.length !== 0) throw new Kr2BrokerError("kr2_broker_response_trailing_bytes");
    return null;
  }
  if (status !== KR2_BROKER_STATUS.ok) {
    throw new Kr2BrokerError(`kr2_broker_open_refused_status_${status}`, status);
  }
  return parseOpened(payload);
}

const slotField = (slot: string) => textField(slot, 128, "slot");
const purposeField = (purpose: string) => textField(purpose, 256, "purpose");
const plaintextField = (plaintext: string) => field(plaintext, 65_536, "plaintext");
const ciphertextField = (ciphertext: string) => textField(ciphertext, 98_304, "ciphertext");
const ivField = (iv: string) => textField(iv, 64, "iv");

export function kr2BrokerSealFreeForm(
  config: Kr2BrokerConfig,
  slot: string,
  purpose: string,
  aad: string,
  plaintext: string,
): Promise<Kr2BrokerSealed> {
  return seal(config, OP_SEAL_FREE, [
    slotField(slot),
    purposeField(purpose),
    textField(aad, 1024, "aad"),
    plaintextField(plaintext),
  ]);
}

export function kr2BrokerOpenFreeForm(
  config: Kr2BrokerConfig,
  slot: string,
  purpose: string,
  aad: string,
  ciphertext: string,
  iv: string,
): Promise<Kr2BrokerOpened | null> {
  return open(config, OP_OPEN_FREE, [
    slotField(slot),
    purposeField(purpose),
    textField(aad, 1024, "aad"),
    ciphertextField(ciphertext),
    ivField(iv),
  ]);
}

export interface Kr2BrokerContextFields {
  schemaVer: number;
  table: string;
  column: string;
  rowId: string;
  subjectId: string;
  padding: "padme" | "fixed";
}

function contextFields(ctx: Kr2BrokerContextFields): Uint8Array[] {
  if (!Number.isInteger(ctx.schemaVer) || ctx.schemaVer < 1 || ctx.schemaVer > 2 ** 31 - 1) {
    throw new Kr2BrokerError("kr2_broker_schema_ver_invalid");
  }
  const schema = new Uint8Array(4);
  new DataView(schema.buffer).setUint32(0, ctx.schemaVer);
  return [
    new Uint8Array([ctx.padding === "padme" ? 1 : ctx.padding === "fixed" ? 2 : 0]),
    schema,
    textField(ctx.table, 256, "table"),
    textField(ctx.column, 256, "column"),
    textField(ctx.rowId, 256, "row_id"),
    textField(ctx.subjectId, 256, "subject_id"),
  ];
}

export function kr2BrokerSealContext(
  config: Kr2BrokerConfig,
  slot: string,
  purpose: string,
  context: Kr2BrokerContextFields,
  plaintext: string,
): Promise<Kr2BrokerSealed> {
  return seal(config, OP_SEAL_CONTEXT, [
    slotField(slot),
    purposeField(purpose),
    ...contextFields(context),
    plaintextField(plaintext),
  ]);
}

export function kr2BrokerOpenContext(
  config: Kr2BrokerConfig,
  slot: string,
  purpose: string,
  context: Kr2BrokerContextFields,
  ciphertext: string,
  iv: string,
): Promise<Kr2BrokerOpened | null> {
  return open(config, OP_OPEN_CONTEXT, [
    slotField(slot),
    purposeField(purpose),
    ...contextFields(context),
    ciphertextField(ciphertext),
    ivField(iv),
  ]);
}

export interface Kr2BrokerBlindIndex {
  kid: Kr2Kid;
  /** 32-byte deterministic index, lowercase hex. */
  indexHex: string;
}

export interface Kr2BrokerPepperCandidate {
  kid: Kr2Kid;
  /** 32-byte legacy pepper hash, lowercase hex. */
  hashHex: string;
}

const hex32 = (bytes: Uint8Array, what: string): string => {
  if (bytes.length !== 32) {
    throw new Kr2BrokerError(`kr2_broker_response_${what}_invalid`);
  }
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
};

const parseKid = (bytes: Uint8Array): Kr2Kid => {
  const kid = strictDec.decode(bytes);
  if (kid !== "v1" && kid !== "v2") {
    throw new Kr2BrokerError("kr2_broker_response_kid_invalid");
  }
  return kid;
};

async function indexOp(
  config: Kr2BrokerConfig,
  opcode: number,
  slot: string,
  purpose: string,
  value: string,
): Promise<Uint8Array> {
  const { status, payload } = await callBroker(config, opcode, [
    slotField(slot),
    purposeField(purpose),
    textField(value, 1024, "value"),
  ]);
  if (status !== KR2_BROKER_STATUS.ok) {
    // Every refusal throws, including allowlist (9) and invalid
    // value shape (6): unlike open, there is no "does not verify"
    // null here -- a caller must never store a fallback hash or
    // an empty candidate list because the broker refused.
    throw new Kr2BrokerError(
      `kr2_broker_index_refused_status_${status}`, status,
    );
  }
  return payload;
}

/**
 * Typed blind index for one allowlisted blind slot. The slot's
 * provisioning fixes (purpose, table, column, normalization);
 * `purpose` must match it exactly and `value` is normalized
 * inside the broker. Returns the current-kid index only: blind
 * indexes are new-write values, dual-lookup during a rotation
 * window is the pepper op's job (or a second blind slot).
 */
export async function kr2BrokerBlindIndex(
  config: Kr2BrokerConfig,
  slot: string,
  purpose: string,
  value: string,
): Promise<Kr2BrokerBlindIndex> {
  const payload = await indexOp(config, OP_BLIND_INDEX, slot, purpose, value);
  const [kidBytes, indexBytes] = decodeFields(payload, [2, 32]) as [
    Uint8Array, Uint8Array,
  ];
  return { kid: parseKid(kidBytes), indexHex: hex32(indexBytes, "blind_index") };
}

/**
 * Legacy pepper dual-lookup candidates for one allowlisted
 * pepper slot, current kid first. The slot purpose IS the legacy
 * hash label; the broker reproduces the pre-broker TS HMAC
 * byte-identically so stored hashes keep matching. Response
 * shape is exact: [v1] alone, or [v2, v1] -- anything else is a
 * broker/client version skew and throws instead of returning a
 * candidate list a caller could store or look up wrongly.
 */
export async function kr2BrokerPepperCandidates(
  config: Kr2BrokerConfig,
  slot: string,
  purpose: string,
  preimage: string,
): Promise<Kr2BrokerPepperCandidate[]> {
  const payload = await indexOp(
    config, OP_PEPPER_CANDIDATES, slot, purpose, preimage,
  );
  // Field count is variable (1 or 2 candidate pairs), so decode
  // with the maximal schema only after counting: decodeFields is
  // exact-count, therefore try the pair shape by payload walk.
  const fields: Uint8Array[] = [];
  let offset = 0;
  while (offset < payload.length) {
    if (fields.length >= 4 || offset + 4 > payload.length) {
      throw new Kr2BrokerError("kr2_broker_response_pepper_shape_invalid");
    }
    const len = new DataView(
      payload.buffer, payload.byteOffset + offset,
    ).getUint32(0);
    const cap = fields.length % 2 === 0 ? 2 : 32;
    if (len > cap || offset + 4 + len > payload.length) {
      throw new Kr2BrokerError("kr2_broker_response_pepper_shape_invalid");
    }
    fields.push(payload.subarray(offset + 4, offset + 4 + len));
    offset += 4 + len;
  }
  if (fields.length !== 2 && fields.length !== 4) {
    throw new Kr2BrokerError("kr2_broker_response_pepper_shape_invalid");
  }
  const candidates: Kr2BrokerPepperCandidate[] = [];
  for (let i = 0; i < fields.length; i += 2) {
    candidates.push({
      kid: parseKid(fields[i]!),
      hashHex: hex32(fields[i + 1]!, "pepper_hash"),
    });
  }
  const shape = candidates.map((c) => c.kid).join(",");
  if (shape !== "v1" && shape !== "v2,v1") {
    throw new Kr2BrokerError("kr2_broker_response_pepper_kid_shape_invalid");
  }
  if (candidates.length === 2 && candidates[0]!.hashHex === candidates[1]!.hashHex) {
    throw new Kr2BrokerError("kr2_broker_response_pepper_duplicate_invalid");
  }
  return candidates;
}
