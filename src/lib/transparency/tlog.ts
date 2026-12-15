/**
 * ROUT transparency log engine — pure, sans-I/O, no live wiring.
 *
 * Implements the static tiled transparency log formats of the Community
 * Cryptography Specification Project (C2SP):
 *
 * - c2sp.org/tlog-tiles@v1.0.0      — tile / entry-bundle layout (height 8,
 *                                     256 hashes per full tile, `.p/<W>`
 *                                     partial tiles, `xNNN` path encoding)
 * - c2sp.org/tlog-checkpoint@v1.1.0 — checkpoint note body (origin, tree
 *                                     size, base64 RFC 6962 root hash)
 * - c2sp.org/signed-note@v1.1.0     — signed notes, Ed25519 log signatures
 *                                     (type 0x01), key IDs, verifier keys
 * - c2sp.org/tlog-cosignature@v1.1.0— timestamped Ed25519 checkpoint
 *                                     cosignatures (type 0x04, `cosignature/v1`)
 * - c2sp.org/tlog-witness@v1.1.0    — `add-checkpoint` request/response
 *                                     semantics (200/400/403/404/409/422),
 *                                     as a pure state machine (no HTTP here)
 *
 * Merkle hashing is RFC 6962 §2.1 SHA-256: leaf `H(0x00 || entry)`, node
 * `H(0x01 || left || right)`, empty-tree root `H("")`. Inclusion and
 * consistency proof generation follows RFC 6962 §2.1.1/§2.1.2; verification
 * follows the RFC 9162 §2.1.3.2/§2.1.4.2 algorithms.
 *
 * ROUT profile restrictions (fail-closed, stricter than the base specs):
 *
 * - Entries are an allowlist of *public anchors only* (release digests,
 *   JWKS/DANE/ECH key rotations, schema chain hashes). There is no raw-entry
 *   append API and no field that can carry user data; unknown types, extra
 *   fields, or malformed values are rejected before hashing.
 * - Checkpoint verification requires a witness cosignature quorum of at
 *   least 1. ML-DSA-44 cosignatures (type 0x06, SHOULD in the specs) are not
 *   implemented yet and are rejected rather than ignored when presented as a
 *   configured key.
 * - Tree sizes are capped at Number.MAX_SAFE_INTEGER.
 *
 * This module holds no keys, performs no I/O, and is not connected to any
 * route, database, or deployment. Signing functions take key material from
 * the caller; production key custody is a separate, later decision.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";

export class TlogError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "TlogError";
    this.code = code;
  }
}

function fail(code: string, message: string): never {
  throw new TlogError(code, message);
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function utf8(text: string): Uint8Array {
  return textEncoder.encode(text);
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export function base64Encode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!;
    const b = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    out += B64_ALPHABET[a >> 2];
    out += B64_ALPHABET[((a & 0x03) << 4) | (b >> 4)];
    out += i + 1 < bytes.length ? B64_ALPHABET[((b & 0x0f) << 2) | (c >> 6)] : "=";
    out += i + 2 < bytes.length ? B64_ALPHABET[c & 0x3f] : "=";
  }
  return out;
}

/** Strict canonical base64 (RFC 4648 §3.5): rejects non-canonical encodings. */
export function base64Decode(text: string): Uint8Array {
  if (text.length === 0 || text.length % 4 !== 0) {
    fail("bad-base64", "base64 length must be a non-zero multiple of 4");
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
    fail("bad-base64", "base64 contains invalid characters or padding");
  }
  const padding = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((text.length / 4) * 3 - padding);
  let offset = 0;
  for (let i = 0; i < text.length; i += 4) {
    const values = [0, 1, 2, 3].map((j) => {
      const ch = text[i + j]!;
      return ch === "=" ? 0 : B64_ALPHABET.indexOf(ch);
    });
    const triple = (values[0]! << 18) | (values[1]! << 12) | (values[2]! << 6) | values[3]!;
    if (offset < out.length) out[offset++] = (triple >> 16) & 0xff;
    if (offset < out.length) out[offset++] = (triple >> 8) & 0xff;
    if (offset < out.length) out[offset++] = triple & 0xff;
  }
  if (base64Encode(out) !== text) {
    fail("bad-base64", "base64 is not canonical");
  }
  return out;
}

// ---------------------------------------------------------------------------
// RFC 6962 Merkle tree
// ---------------------------------------------------------------------------

export const HASH_LENGTH = 32;

function requireHash(hash: Uint8Array, what: string): Uint8Array {
  if (!(hash instanceof Uint8Array) || hash.length !== HASH_LENGTH) {
    fail("bad-hash", `${what} must be a 32-byte hash`);
  }
  return hash;
}

function requireSize(size: number, what: string): number {
  if (!Number.isSafeInteger(size) || size < 0) {
    fail("bad-size", `${what} must be a non-negative safe integer`);
  }
  return size;
}

export function leafHash(entry: Uint8Array): Uint8Array {
  return sha256(concatBytes([new Uint8Array([0x00]), entry]));
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  requireHash(left, "left node hash");
  requireHash(right, "right node hash");
  return sha256(concatBytes([new Uint8Array([0x01]), left, right]));
}

export function emptyTreeRoot(): Uint8Array {
  return sha256(new Uint8Array(0));
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Merkle Tree Hash of leafHashes[start:end] (RFC 6962 §2.1). */
function merkleTreeHash(leafHashes: readonly Uint8Array[], start: number, end: number): Uint8Array {
  const n = end - start;
  if (n === 0) return emptyTreeRoot();
  if (n === 1) return leafHashes[start]!.slice();
  const k = largestPowerOfTwoLessThan(n);
  return nodeHash(
    merkleTreeHash(leafHashes, start, start + k),
    merkleTreeHash(leafHashes, start + k, end),
  );
}

export function merkleRoot(leafHashes: readonly Uint8Array[]): Uint8Array {
  for (const hash of leafHashes) requireHash(hash, "leaf hash");
  return merkleTreeHash(leafHashes, 0, leafHashes.length);
}

// --- Inclusion proofs (RFC 6962 §2.1.1 generation, RFC 9162 §2.1.3.2 verify)

function inclusionPath(
  leafHashes: readonly Uint8Array[],
  index: number,
  start: number,
  end: number,
  out: Uint8Array[],
): void {
  const n = end - start;
  if (n <= 1) return;
  const k = largestPowerOfTwoLessThan(n);
  if (index < start + k) {
    inclusionPath(leafHashes, index, start, start + k, out);
    out.push(merkleTreeHash(leafHashes, start + k, end));
  } else {
    inclusionPath(leafHashes, index, start + k, end, out);
    out.push(merkleTreeHash(leafHashes, start, start + k));
  }
}

export function inclusionProof(
  leafHashes: readonly Uint8Array[],
  index: number,
  treeSize: number = leafHashes.length,
): Uint8Array[] {
  requireSize(treeSize, "tree size");
  if (!Number.isSafeInteger(index) || index < 0 || index >= treeSize) {
    fail("bad-index", "inclusion proof index out of range");
  }
  if (treeSize > leafHashes.length) {
    fail("bad-size", "tree size exceeds available leaf hashes");
  }
  const out: Uint8Array[] = [];
  inclusionPath(leafHashes, index, 0, treeSize, out);
  return out;
}

export function verifyInclusionProof(args: {
  leafHash: Uint8Array;
  index: number;
  treeSize: number;
  proof: readonly Uint8Array[];
  rootHash: Uint8Array;
}): boolean {
  const { index, treeSize, proof } = args;
  requireHash(args.leafHash, "leaf hash");
  requireHash(args.rootHash, "root hash");
  requireSize(treeSize, "tree size");
  if (!Number.isSafeInteger(index) || index < 0 || index >= treeSize) return false;
  if (proof.length > 63) return false;
  for (const hash of proof) {
    if (!(hash instanceof Uint8Array) || hash.length !== HASH_LENGTH) return false;
  }
  let fn = index;
  let sn = treeSize - 1;
  let r: Uint8Array = args.leafHash.slice();
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn !== 0 && fn % 2 === 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesEqual(r, args.rootHash);
}

// --- Consistency proofs (RFC 6962 §2.1.2 generation, RFC 9162 §2.1.4.2 verify)

function subproof(
  leafHashes: readonly Uint8Array[],
  m: number,
  start: number,
  end: number,
  complete: boolean,
  out: Uint8Array[],
): void {
  const n = end - start;
  if (m === n) {
    if (!complete) out.push(merkleTreeHash(leafHashes, start, end));
    return;
  }
  const k = largestPowerOfTwoLessThan(n);
  if (m <= k) {
    subproof(leafHashes, m, start, start + k, complete, out);
    out.push(merkleTreeHash(leafHashes, start + k, end));
  } else {
    subproof(leafHashes, m - k, start + k, end, false, out);
    out.push(merkleTreeHash(leafHashes, start, start + k));
  }
}

export function consistencyProof(
  leafHashes: readonly Uint8Array[],
  firstSize: number,
  secondSize: number = leafHashes.length,
): Uint8Array[] {
  requireSize(firstSize, "first tree size");
  requireSize(secondSize, "second tree size");
  if (firstSize > secondSize) fail("bad-size", "first size exceeds second size");
  if (secondSize > leafHashes.length) {
    fail("bad-size", "second size exceeds available leaf hashes");
  }
  if (firstSize === 0 || firstSize === secondSize) return [];
  const out: Uint8Array[] = [];
  subproof(leafHashes, firstSize, 0, secondSize, true, out);
  return out;
}

function isPowerOfTwo(n: number): boolean {
  return n > 0 && (n & (n - 1)) === 0;
}

export function verifyConsistencyProof(args: {
  firstSize: number;
  firstRootHash: Uint8Array;
  secondSize: number;
  secondRootHash: Uint8Array;
  proof: readonly Uint8Array[];
}): boolean {
  const { firstSize, secondSize, proof } = args;
  requireHash(args.firstRootHash, "first root hash");
  requireHash(args.secondRootHash, "second root hash");
  requireSize(firstSize, "first tree size");
  requireSize(secondSize, "second tree size");
  if (firstSize > secondSize) return false;
  if (proof.length > 63) return false;
  for (const hash of proof) {
    if (!(hash instanceof Uint8Array) || hash.length !== HASH_LENGTH) return false;
  }
  if (firstSize === 0) {
    return proof.length === 0 && bytesEqual(args.firstRootHash, emptyTreeRoot());
  }
  if (firstSize === secondSize) {
    return proof.length === 0 && bytesEqual(args.firstRootHash, args.secondRootHash);
  }
  const nodes = isPowerOfTwo(firstSize) ? [args.firstRootHash, ...proof] : [...proof];
  if (nodes.length === 0) return false;
  let fn = firstSize - 1;
  let sn = secondSize - 1;
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr: Uint8Array = nodes[0]!.slice();
  let sr: Uint8Array = nodes[0]!.slice();
  for (const p of nodes.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(p, fr);
      sr = nodeHash(p, sr);
      if (fn % 2 === 0) {
        while (fn !== 0 && fn % 2 === 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      sr = nodeHash(sr, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return (
    sn === 0 && bytesEqual(fr, args.firstRootHash) && bytesEqual(sr, args.secondRootHash)
  );
}

// ---------------------------------------------------------------------------
// C2SP tlog-tiles layout
// ---------------------------------------------------------------------------

export const TILE_WIDTH = 256;
export const TILE_HEIGHT = 8;

/** Encode a tile index as zero-padded 3-digit path elements (`x001/x234/067`). */
export function encodeTileIndex(index: number): string {
  requireSize(index, "tile index");
  const groups: string[] = [];
  let rest = index;
  do {
    groups.unshift(String(rest % 1000).padStart(3, "0"));
    rest = Math.floor(rest / 1000);
  } while (rest > 0);
  return groups.map((group, i) => (i < groups.length - 1 ? `x${group}` : group)).join("/");
}

export function tilePath(level: number, index: number, width: number = TILE_WIDTH): string {
  if (!Number.isSafeInteger(level) || level < 0 || level > 63) {
    fail("bad-tile", "tile level must be between 0 and 63");
  }
  if (!Number.isSafeInteger(width) || width < 1 || width > TILE_WIDTH) {
    fail("bad-tile", "tile width must be between 1 and 256");
  }
  const base = `tile/${level}/${encodeTileIndex(index)}`;
  return width === TILE_WIDTH ? base : `${base}.p/${width}`;
}

export function entryBundlePath(index: number, width: number = TILE_WIDTH): string {
  if (!Number.isSafeInteger(width) || width < 1 || width > TILE_WIDTH) {
    fail("bad-tile", "entry bundle width must be between 1 and 256");
  }
  const base = `tile/entries/${encodeTileIndex(index)}`;
  return width === TILE_WIDTH ? base : `${base}.p/${width}`;
}

export interface ParsedTilePath {
  kind: "tile" | "entries";
  level: number;
  index: number;
  width: number;
}

/** Strictly parse a tile/entry-bundle path; anything non-canonical is rejected. */
export function parseTilePath(path: string): ParsedTilePath {
  const match =
    /^tile\/(?:(\d+)|entries)\/((?:x\d{3}\/)*\d{3})(?:\.p\/(\d+))?$/.exec(path);
  if (!match) fail("bad-tile-path", `not a canonical tile path: ${path}`);
  const [, levelText, indexText, widthText] = match;
  const level = levelText === undefined ? 0 : Number(levelText);
  if (level > 63 || String(level) !== levelText && levelText !== undefined) {
    fail("bad-tile-path", "tile level is not canonical");
  }
  const groups = indexText!.split("/");
  let index = 0;
  for (const group of groups) {
    index = index * 1000 + Number(group.replace(/^x/, ""));
    if (!Number.isSafeInteger(index)) fail("bad-tile-path", "tile index too large");
  }
  if (encodeTileIndex(index) !== indexText) {
    fail("bad-tile-path", "tile index encoding is not canonical");
  }
  const width = widthText === undefined ? TILE_WIDTH : Number(widthText);
  if (width < 1 || width > 255 || String(width) !== widthText) {
    if (widthText !== undefined) fail("bad-tile-path", "partial tile width is not canonical");
  }
  return { kind: levelText === undefined ? "entries" : "tile", level, index, width };
}

/** Width of the rightmost tile at `level` for a tree of `treeSize` (0 = none). */
export function partialTileWidth(treeSize: number, level: number): number {
  requireSize(treeSize, "tree size");
  if (!Number.isSafeInteger(level) || level < 0 || level > 63) {
    fail("bad-tile", "tile level must be between 0 and 63");
  }
  const span = TILE_WIDTH ** level;
  if (!Number.isSafeInteger(span)) fail("bad-tile", "tile level span too large");
  return Math.floor(treeSize / span) % TILE_WIDTH;
}

export interface TileResource {
  path: string;
  level: number;
  index: number;
  width: number;
}

/** Every tile + entry-bundle resource that represents a tree of `treeSize`. */
export function tileResourcesForSize(treeSize: number): TileResource[] {
  requireSize(treeSize, "tree size");
  const resources: TileResource[] = [];
  if (treeSize === 0) return resources;
  for (let level = 0; ; level++) {
    const span = TILE_WIDTH ** level;
    const fullTiles = Math.floor(treeSize / (span * TILE_WIDTH));
    for (let index = 0; index < fullTiles; index++) {
      resources.push({ path: tilePath(level, index), level, index, width: TILE_WIDTH });
    }
    const partial = partialTileWidth(treeSize, level);
    if (partial > 0) {
      resources.push({
        path: tilePath(level, fullTiles, partial),
        level,
        index: fullTiles,
        width: partial,
      });
    }
    if (span > treeSize) break;
  }
  const fullBundles = Math.floor(treeSize / TILE_WIDTH);
  for (let index = 0; index < fullBundles; index++) {
    resources.push({ path: entryBundlePath(index), level: 0, index, width: TILE_WIDTH });
  }
  const partialBundle = treeSize % TILE_WIDTH;
  if (partialBundle > 0) {
    resources.push({
      path: entryBundlePath(fullBundles, partialBundle),
      level: 0,
      index: fullBundles,
      width: partialBundle,
    });
  }
  return resources;
}

/**
 * The concatenated hashes of one tile (256 hashes = 8192 bytes when full).
 * Each hash at level l is the Merkle Tree Hash of a full 256^l-leaf subtree.
 */
export function tileHashes(
  leafHashes: readonly Uint8Array[],
  level: number,
  index: number,
): Uint8Array {
  requireSize(index, "tile index");
  if (!Number.isSafeInteger(level) || level < 0 || level > 63) {
    fail("bad-tile", "tile level must be between 0 and 63");
  }
  const span = TILE_WIDTH ** level;
  const tileStart = index * span * TILE_WIDTH;
  if (!Number.isSafeInteger(tileStart)) fail("bad-tile", "tile index too large");
  const available = Math.floor((leafHashes.length - tileStart) / span);
  const width = Math.min(TILE_WIDTH, available);
  if (width <= 0) fail("bad-tile", "tile does not exist for this tree size");
  const out = new Uint8Array(width * HASH_LENGTH);
  for (let i = 0; i < width; i++) {
    const start = tileStart + i * span;
    out.set(merkleTreeHash(leafHashes, start, start + span), i * HASH_LENGTH);
  }
  return out;
}

export const MAX_ENTRY_LENGTH = 0xffff;

/** Entry bundle: sequence of big-endian uint16 length-prefixed entries. */
export function encodeEntryBundle(entries: readonly Uint8Array[]): Uint8Array {
  if (entries.length > TILE_WIDTH) fail("bad-bundle", "entry bundle holds at most 256 entries");
  const parts: Uint8Array[] = [];
  for (const entry of entries) {
    if (entry.length > MAX_ENTRY_LENGTH) {
      fail("bad-bundle", "entry exceeds uint16 length prefix");
    }
    parts.push(new Uint8Array([(entry.length >> 8) & 0xff, entry.length & 0xff]), entry);
  }
  return concatBytes(parts);
}

export function decodeEntryBundle(bundle: Uint8Array, expectedWidth?: number): Uint8Array[] {
  const entries: Uint8Array[] = [];
  let offset = 0;
  while (offset < bundle.length) {
    if (offset + 2 > bundle.length) fail("bad-bundle", "truncated entry length prefix");
    const length = (bundle[offset]! << 8) | bundle[offset + 1]!;
    offset += 2;
    if (offset + length > bundle.length) fail("bad-bundle", "truncated entry");
    entries.push(bundle.slice(offset, offset + length));
    offset += length;
    if (entries.length > TILE_WIDTH) fail("bad-bundle", "entry bundle holds at most 256 entries");
  }
  if (expectedWidth !== undefined && entries.length !== expectedWidth) {
    fail("bad-bundle", "entry bundle width does not match tile width");
  }
  return entries;
}

// ---------------------------------------------------------------------------
// Allowlisted public-anchor entries (ROUT profile; no user data, fail-closed)
// ---------------------------------------------------------------------------

const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const VERSION_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/;
const KID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const HOSTNAME_PATTERN =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*rout\.be$/;
const JWKS_ALGORITHMS = ["EdDSA", "ES256", "ES384"] as const;

export type AnchorEntry =
  | { type: "release-digest"; version: string; digest: string; commit: string }
  | { type: "jwks-key-rotation"; kid: string; alg: (typeof JWKS_ALGORITHMS)[number]; thumbprint: string }
  | { type: "dane-key-rotation"; name: string; digest: string }
  | { type: "ech-key-rotation"; name: string; configDigest: string }
  | { type: "schema-chain-hash"; schemaVersion: number; chainHash: string; previousChainHash: string }
  | {
      type: "audit-chain-head";
      day: string;
      lastId: number;
      lastHash: string;
      rowCount: number;
      disclosureRoot: string;
    };

const ANCHOR_FIELDS: Record<AnchorEntry["type"], readonly string[]> = {
  "release-digest": ["type", "version", "digest", "commit"],
  "jwks-key-rotation": ["type", "kid", "alg", "thumbprint"],
  "dane-key-rotation": ["type", "name", "digest"],
  "ech-key-rotation": ["type", "name", "configDigest"],
  "schema-chain-hash": ["type", "schemaVersion", "chainHash", "previousChainHash"],
  "audit-chain-head": ["type", "day", "lastId", "lastHash", "rowCount", "disclosureRoot"],
};

function requireField(value: unknown, pattern: RegExp, what: string): string {
  if (typeof value !== "string" || !pattern.test(value)) {
    fail("bad-entry", `${what} is missing or malformed`);
  }
  return value;
}

/**
 * Validate an entry against the public-anchor allowlist. Unknown types,
 * extra fields (where user data could hide), and malformed values throw.
 */
export function validateAnchorEntry(entry: unknown): AnchorEntry {
  if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
    fail("bad-entry", "entry must be an object");
  }
  const record = entry as Record<string, unknown>;
  const type = record["type"];
  if (typeof type !== "string" || !(type in ANCHOR_FIELDS)) {
    fail("bad-entry", `entry type is not on the public-anchor allowlist: ${String(type)}`);
  }
  const allowed = ANCHOR_FIELDS[type as AnchorEntry["type"]];
  const keys = Object.keys(record);
  if (keys.length !== allowed.length || !allowed.every((key) => keys.includes(key))) {
    fail("bad-entry", `entry fields must be exactly: ${allowed.join(", ")}`);
  }
  switch (type) {
    case "release-digest":
      return {
        type,
        version: requireField(record["version"], VERSION_PATTERN, "release version"),
        digest: requireField(record["digest"], DIGEST_PATTERN, "release digest"),
        commit: requireField(record["commit"], /^[0-9a-f]{40}$/, "release commit"),
      };
    case "jwks-key-rotation": {
      const alg = record["alg"];
      if (typeof alg !== "string" || !(JWKS_ALGORITHMS as readonly string[]).includes(alg)) {
        fail("bad-entry", "JWKS algorithm is not on the allowlist");
      }
      return {
        type,
        kid: requireField(record["kid"], KID_PATTERN, "JWKS kid"),
        alg: alg as (typeof JWKS_ALGORITHMS)[number],
        thumbprint: requireField(record["thumbprint"], DIGEST_PATTERN, "JWKS thumbprint"),
      };
    }
    case "dane-key-rotation":
      return {
        type,
        name: requireField(record["name"], HOSTNAME_PATTERN, "DANE name (rout.be zone only)"),
        digest: requireField(record["digest"], DIGEST_PATTERN, "DANE digest"),
      };
    case "ech-key-rotation":
      return {
        type,
        name: requireField(record["name"], HOSTNAME_PATTERN, "ECH name (rout.be zone only)"),
        configDigest: requireField(record["configDigest"], DIGEST_PATTERN, "ECH config digest"),
      };
    case "schema-chain-hash": {
      const schemaVersion = record["schemaVersion"];
      if (!Number.isSafeInteger(schemaVersion) || (schemaVersion as number) < 1) {
        fail("bad-entry", "schema version must be a positive integer");
      }
      return {
        type,
        schemaVersion: schemaVersion as number,
        chainHash: requireField(record["chainHash"], DIGEST_PATTERN, "schema chain hash"),
        previousChainHash: requireField(
          record["previousChainHash"],
          DIGEST_PATTERN,
          "previous schema chain hash",
        ),
      };
    }
    case "audit-chain-head": {
      // Postgres audit chain head + disclosure-heads Merkle root
      // (CEILING-4, src/lib/zkdb/anchor.ts). Hashes and counts only:
      // no user id or per-user value can be encoded in this type.
      const lastId = record["lastId"];
      const rowCount = record["rowCount"];
      if (!Number.isSafeInteger(lastId) || (lastId as number) < 0) {
        fail("bad-entry", "audit last id must be a non-negative integer");
      }
      if (!Number.isSafeInteger(rowCount) || (rowCount as number) < 0) {
        fail("bad-entry", "audit row count must be a non-negative integer");
      }
      return {
        type,
        day: requireField(record["day"], /^\d{4}-\d{2}-\d{2}$/, "audit day"),
        lastId: lastId as number,
        lastHash: requireField(record["lastHash"], DIGEST_PATTERN, "audit head hash"),
        rowCount: rowCount as number,
        disclosureRoot: requireField(record["disclosureRoot"], DIGEST_PATTERN, "disclosure root"),
      };
    }
    default:
      return fail("bad-entry", "unreachable entry type");
  }
}

/**
 * Canonical entry encoding: `rout-anchor/v1` header, type line, then
 * `key=value` lines in allowlist order. Deterministic; no free-text field
 * exists in any allowlisted type, so no user data can be encoded.
 */
export function encodeAnchorEntry(entry: AnchorEntry): Uint8Array {
  const valid = validateAnchorEntry(entry);
  const lines = ["rout-anchor/v1", valid.type];
  for (const field of ANCHOR_FIELDS[valid.type]) {
    if (field === "type") continue;
    lines.push(`${field}=${String((valid as Record<string, unknown>)[field])}`);
  }
  return utf8(lines.join("\n") + "\n");
}

export function decodeAnchorEntry(bytes: Uint8Array): AnchorEntry {
  let text: string;
  try {
    text = textDecoder.decode(bytes);
  } catch {
    return fail("bad-entry", "entry is not valid UTF-8");
  }
  if (!text.endsWith("\n") || /[\u0000-\u0009\u000b-\u001f\u007f]/.test(text)) {
    fail("bad-entry", "entry encoding is malformed");
  }
  const lines = text.slice(0, -1).split("\n");
  if (lines[0] !== "rout-anchor/v1" || lines.length < 2) {
    fail("bad-entry", "entry header is malformed");
  }
  const type = lines[1]!;
  if (!(type in ANCHOR_FIELDS)) {
    fail("bad-entry", `entry type is not on the public-anchor allowlist: ${type}`);
  }
  const fields = ANCHOR_FIELDS[type as AnchorEntry["type"]].filter((f) => f !== "type");
  if (lines.length !== fields.length + 2) fail("bad-entry", "entry field count mismatch");
  const record: Record<string, unknown> = { type };
  fields.forEach((field, i) => {
    const line = lines[i + 2]!;
    const prefix = `${field}=`;
    if (!line.startsWith(prefix)) fail("bad-entry", `entry field order mismatch at ${field}`);
    const value = line.slice(prefix.length);
    record[field] =
      field === "schemaVersion" || field === "lastId" || field === "rowCount"
        ? /^[0-9]+$/.test(value)
          ? Number(value)
          : fail("bad-entry", `${field} is malformed`)
        : value;
  });
  const entry = validateAnchorEntry(record);
  if (!bytesEqual(encodeAnchorEntry(entry), bytes)) {
    fail("bad-entry", "entry encoding is not canonical");
  }
  return entry;
}

// ---------------------------------------------------------------------------
// Signed notes, checkpoints, cosignatures (C2SP)
// ---------------------------------------------------------------------------

export const SIGNATURE_TYPE_LOG = 0x01;
export const SIGNATURE_TYPE_COSIGNATURE = 0x04;
const MAX_SIGNATURE_LINES = 64;

/** Cosigner name / log origin: 1–255 bytes, no Unicode spaces, `+`, or controls. */
export function validateCosignerName(name: string): string {
  if (typeof name !== "string" || name.length === 0) fail("bad-name", "name is empty");
  if (utf8(name).length > 255) fail("bad-name", "name exceeds 255 bytes");
  if (/[\s+\u0000-\u001f\u007f]/u.test(name)) {
    fail("bad-name", "name contains a space, plus, or control character");
  }
  return name;
}

export function keyId(name: string, signatureType: number, publicKey: Uint8Array): Uint8Array {
  validateCosignerName(name);
  return sha256(
    concatBytes([utf8(name), new Uint8Array([0x0a, signatureType]), publicKey]),
  ).slice(0, 4);
}

export interface VerifierKey {
  name: string;
  signatureType: number;
  publicKey: Uint8Array;
  keyId: Uint8Array;
}

export function makeVerifierKey(
  name: string,
  signatureType: number,
  publicKey: Uint8Array,
): VerifierKey {
  validateCosignerName(name);
  if (signatureType !== SIGNATURE_TYPE_LOG && signatureType !== SIGNATURE_TYPE_COSIGNATURE) {
    fail(
      "unsupported-key-type",
      `signature type 0x${signatureType.toString(16)} is not implemented (Ed25519 0x01/0x04 only)`,
    );
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) {
    fail("bad-key", "Ed25519 public key must be 32 bytes");
  }
  return {
    name,
    signatureType,
    publicKey: publicKey.slice(),
    keyId: keyId(name, signatureType, publicKey),
  };
}

/** vkey encoding: `<name>+hex(key ID)+base64(signature type || public key)`. */
export function encodeVerifierKey(key: VerifierKey): string {
  return `${key.name}+${toHex(key.keyId)}+${base64Encode(
    concatBytes([new Uint8Array([key.signatureType]), key.publicKey]),
  )}`;
}

export function parseVerifierKey(text: string): VerifierKey {
  // The base64 material may itself contain '+', so split on the first two
  // plus signs only (the name can never contain one).
  const match = /^([^+\s]+)\+([0-9a-f]{8})\+(.+)$/.exec(text);
  if (!match) fail("bad-vkey", "vkey must be <name>+hex(key ID)+base64(material)");
  const [, name, keyIdHex, material] = match as unknown as [string, string, string, string];
  const decoded = base64Decode(material);
  if (decoded.length < 1) fail("bad-vkey", "vkey material is empty");
  const key = makeVerifierKey(name, decoded[0]!, decoded.slice(1));
  if (toHex(key.keyId) !== keyIdHex) fail("bad-vkey", "vkey key ID does not match key material");
  return key;
}

function ed25519Sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== 32) {
    fail("bad-key", "Ed25519 secret key seed must be 32 bytes");
  }
  return ed25519.sign(message, secretKey);
}

function ed25519Verify(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    // Strict RFC 8032 verification (not ZIP-215): rejects small-order keys
    // and non-canonical S, matching the strictest checkpoint verifiers.
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}

export interface NoteSignature {
  name: string;
  keyId: Uint8Array;
  /** Raw signature bytes after the 4-byte key ID. */
  signature: Uint8Array;
}

export interface SignedNote {
  /** Note text, including its final newline, excluding the blank separator. */
  text: string;
  signatures: NoteSignature[];
}

export function parseSignedNote(note: string): SignedNote {
  if (typeof note !== "string" || !note.endsWith("\n")) {
    fail("bad-note", "signed note must end with a newline");
  }
  if (/[\u0000-\u0009\u000b-\u001f\u007f]/.test(note)) {
    fail("bad-note", "signed note contains control characters");
  }
  const separator = note.lastIndexOf("\n\n");
  if (separator < 0) fail("bad-note", "signed note has no blank-line separator");
  const text = note.slice(0, separator + 1);
  const signatureBlock = note.slice(separator + 2);
  const lines = signatureBlock.slice(0, -1).split("\n");
  if (lines.length < 1 || lines.length > MAX_SIGNATURE_LINES) {
    fail("bad-note", "signed note signature count out of range");
  }
  const signatures: NoteSignature[] = [];
  const seen = new Set<string>();
  for (const line of lines) {
    const match = /^— (\S+) ([A-Za-z0-9+/]+={0,2})$/.exec(line);
    if (!match) fail("bad-note", "malformed signature line");
    const name = validateCosignerName(match[1]!);
    const decoded = base64Decode(match[2]!);
    if (decoded.length <= 4) fail("bad-note", "signature line payload too short");
    const id = decoded.slice(0, 4);
    const dedupeKey = `${name}\n${toHex(id)}`;
    if (seen.has(dedupeKey)) {
      fail("bad-note", "duplicate signature line for same key name and ID");
    }
    seen.add(dedupeKey);
    signatures.push({ name, keyId: id, signature: decoded.slice(4) });
  }
  return { text, signatures };
}

export function formatSignatureLine(signature: NoteSignature): string {
  return `— ${signature.name} ${base64Encode(
    concatBytes([signature.keyId, signature.signature]),
  )}\n`;
}

export interface Checkpoint {
  origin: string;
  treeSize: number;
  rootHash: Uint8Array;
  extensionLines: string[];
}

export function formatCheckpointBody(checkpoint: Checkpoint): string {
  validateCosignerName(checkpoint.origin);
  requireSize(checkpoint.treeSize, "tree size");
  requireHash(checkpoint.rootHash, "root hash");
  if (checkpoint.treeSize === 0 && !bytesEqual(checkpoint.rootHash, emptyTreeRoot())) {
    fail("bad-checkpoint", "size-zero checkpoint must carry the empty-tree root");
  }
  for (const line of checkpoint.extensionLines) {
    if (line.length === 0 || /[\u0000-\u001f\u007f]/.test(line)) {
      fail("bad-checkpoint", "extension lines must be non-empty without controls");
    }
  }
  return (
    [checkpoint.origin, String(checkpoint.treeSize), base64Encode(checkpoint.rootHash),
      ...checkpoint.extensionLines].join("\n") + "\n"
  );
}

export function parseCheckpointBody(text: string): Checkpoint {
  if (!text.endsWith("\n")) fail("bad-checkpoint", "checkpoint body must end with a newline");
  const lines = text.slice(0, -1).split("\n");
  if (lines.length < 3) fail("bad-checkpoint", "checkpoint body needs at least three lines");
  const [origin, sizeText, rootText, ...extensionLines] = lines as [
    string, string, string, ...string[],
  ];
  validateCosignerName(origin);
  if (!/^(0|[1-9][0-9]*)$/.test(sizeText)) {
    fail("bad-checkpoint", "tree size is not a canonical ASCII decimal");
  }
  const treeSize = Number(sizeText);
  requireSize(treeSize, "tree size");
  const rootHash = base64Decode(rootText);
  requireHash(rootHash, "root hash");
  const checkpoint = { origin, treeSize, rootHash, extensionLines };
  if (formatCheckpointBody(checkpoint) !== text) {
    fail("bad-checkpoint", "checkpoint body is not canonical");
  }
  return checkpoint;
}

export interface ParsedCheckpoint {
  checkpoint: Checkpoint;
  note: SignedNote;
}

export function parseSignedCheckpoint(note: string): ParsedCheckpoint {
  const parsed = parseSignedNote(note);
  return { checkpoint: parseCheckpointBody(parsed.text), note: parsed };
}

/** Sign a checkpoint with the log key (Ed25519 type 0x01 over the note text). */
export function signCheckpoint(checkpoint: Checkpoint, logSecretKey: Uint8Array): string {
  const body = formatCheckpointBody(checkpoint);
  const publicKey = ed25519.getPublicKey(logSecretKey);
  const signature: NoteSignature = {
    name: checkpoint.origin,
    keyId: keyId(checkpoint.origin, SIGNATURE_TYPE_LOG, publicKey),
    signature: ed25519Sign(utf8(body), logSecretKey),
  };
  return `${body}\n${formatSignatureLine(signature)}`;
}

function cosignatureMessage(checkpoint: Checkpoint, timestamp: number): Uint8Array {
  return utf8(
    `cosignature/v1\ntime ${timestamp}\n${formatCheckpointBody(checkpoint)}`,
  );
}

function requireTimestamp(timestamp: number): number {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    fail("bad-timestamp", "timestamp must be a non-negative POSIX seconds integer");
  }
  return timestamp;
}

/**
 * Produce a witness cosignature line (type 0x04): 8-byte big-endian
 * timestamp || Ed25519 signature over the `cosignature/v1` message.
 * Callers must only cosign after consistency verification (see Witness).
 */
export function cosignCheckpoint(
  checkpoint: Checkpoint,
  witnessName: string,
  witnessSecretKey: Uint8Array,
  timestamp: number,
): NoteSignature {
  validateCosignerName(witnessName);
  requireTimestamp(timestamp);
  const publicKey = ed25519.getPublicKey(witnessSecretKey);
  const timestampBytes = new Uint8Array(8);
  let rest = BigInt(timestamp);
  for (let i = 7; i >= 0; i--) {
    timestampBytes[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return {
    name: witnessName,
    keyId: keyId(witnessName, SIGNATURE_TYPE_COSIGNATURE, publicKey),
    signature: concatBytes([
      timestampBytes,
      ed25519Sign(cosignatureMessage(checkpoint, timestamp), witnessSecretKey),
    ]),
  };
}

/** Append a signature line to a signed checkpoint, refusing duplicates. */
export function appendSignatureLine(note: string, signature: NoteSignature): string {
  const parsed = parseSignedNote(note);
  const duplicate = parsed.signatures.some(
    (existing) =>
      existing.name === signature.name && bytesEqual(existing.keyId, signature.keyId),
  );
  if (duplicate) fail("bad-note", "signature line already present for this key");
  return note + formatSignatureLine(signature);
}

export interface VerifiedCosignature {
  name: string;
  publicKey: Uint8Array;
  timestamp: number;
}

export interface VerifiedCheckpoint {
  checkpoint: Checkpoint;
  cosignatures: VerifiedCosignature[];
}

export interface CheckpointPolicy {
  origin: string;
  logKey: VerifierKey;
  witnesses: VerifierKey[];
  /** Distinct witness public keys required; must be at least 1. */
  quorum: number;
  /** If set, cosignatures older than this many seconds do not count. */
  maxAgeSeconds?: number;
  /** Cosignatures further than this into the future do not count. Default 300. */
  maxFutureSeconds?: number;
  /** Current POSIX time; required when maxAgeSeconds is set. */
  nowSeconds?: number;
}

function validatePolicy(policy: CheckpointPolicy): void {
  validateCosignerName(policy.origin);
  if (policy.logKey.signatureType !== SIGNATURE_TYPE_LOG) {
    fail("bad-policy", "log key must be an Ed25519 log key (type 0x01)");
  }
  if (policy.logKey.name !== policy.origin) {
    fail("bad-policy", "log key name must equal the checkpoint origin");
  }
  if (!Number.isSafeInteger(policy.quorum) || policy.quorum < 1) {
    fail("bad-policy", "witness quorum must be at least 1");
  }
  if (policy.quorum > policy.witnesses.length) {
    fail("bad-policy", "witness quorum exceeds configured witnesses");
  }
  const seenKeys = new Set<string>();
  for (const witness of policy.witnesses) {
    if (witness.signatureType !== SIGNATURE_TYPE_COSIGNATURE) {
      fail("bad-policy", "witness keys must be cosignature keys (type 0x04)");
    }
    const fingerprint = toHex(witness.publicKey);
    if (seenKeys.has(fingerprint)) {
      fail("bad-policy", "the same witness public key is configured more than once");
    }
    seenKeys.add(fingerprint);
    if (bytesEqual(witness.publicKey, policy.logKey.publicKey)) {
      fail("bad-policy", "witness key must differ from the log key");
    }
  }
  if (policy.maxAgeSeconds !== undefined && policy.nowSeconds === undefined) {
    fail("bad-policy", "nowSeconds is required with maxAgeSeconds");
  }
}

/**
 * Verify the log signature of a checkpoint note. Unknown-key signatures are
 * ignored (signed-note spec); a signature matching the trusted log key's
 * name and ID that fails verification rejects the whole note.
 */
export function verifyLogSignature(parsed: ParsedCheckpoint, logKey: VerifierKey): void {
  let verified = false;
  for (const signature of parsed.note.signatures) {
    if (signature.name !== logKey.name || !bytesEqual(signature.keyId, logKey.keyId)) {
      continue;
    }
    if (
      signature.signature.length !== 64 ||
      !ed25519Verify(signature.signature, utf8(parsed.note.text), logKey.publicKey)
    ) {
      fail("bad-log-signature", "log signature does not verify");
    }
    verified = true;
  }
  if (!verified) fail("missing-log-signature", "no valid log signature on checkpoint");
}

/**
 * Verify a signed checkpoint against a policy: exact origin, log signature,
 * and a quorum of distinct, in-window witness cosignatures. Throws
 * TlogError on any failure; there is no partial-trust return value.
 */
export function verifyCheckpoint(note: string, policy: CheckpointPolicy): VerifiedCheckpoint {
  validatePolicy(policy);
  const parsed = parseSignedCheckpoint(note);
  const { checkpoint } = parsed;
  if (checkpoint.origin !== policy.origin) {
    fail("wrong-origin", `checkpoint origin ${checkpoint.origin} != ${policy.origin}`);
  }
  verifyLogSignature(parsed, policy.logKey);

  const maxFuture = policy.maxFutureSeconds ?? 300;
  const counted = new Map<string, VerifiedCosignature>();
  for (const witness of policy.witnesses) {
    for (const signature of parsed.note.signatures) {
      if (signature.name !== witness.name || !bytesEqual(signature.keyId, witness.keyId)) {
        continue;
      }
      if (signature.signature.length !== 72) {
        fail("bad-cosignature", `cosignature from ${witness.name} has wrong length`);
      }
      let timestamp = 0n;
      for (const byte of signature.signature.slice(0, 8)) {
        timestamp = (timestamp << 8n) | BigInt(byte);
      }
      if (timestamp > BigInt(Number.MAX_SAFE_INTEGER)) {
        fail("bad-cosignature", `cosignature from ${witness.name} timestamp out of range`);
      }
      const timestampSeconds = Number(timestamp);
      const valid = ed25519Verify(
        signature.signature.slice(8),
        cosignatureMessage(checkpoint, timestampSeconds),
        witness.publicKey,
      );
      if (!valid) {
        fail("bad-cosignature", `cosignature from ${witness.name} does not verify`);
      }
      if (policy.nowSeconds !== undefined) {
        if (timestampSeconds > policy.nowSeconds + maxFuture) continue;
        if (
          policy.maxAgeSeconds !== undefined &&
          timestampSeconds < policy.nowSeconds - policy.maxAgeSeconds
        ) {
          continue;
        }
      }
      counted.set(toHex(witness.publicKey), {
        name: witness.name,
        publicKey: witness.publicKey.slice(),
        timestamp: timestampSeconds,
      });
    }
  }
  if (counted.size < policy.quorum) {
    fail(
      "quorum-not-met",
      `witness quorum not met: only ${counted.size} of ${policy.quorum} required cosignatures count`,
    );
  }
  return { checkpoint, cosignatures: [...counted.values()] };
}

// ---------------------------------------------------------------------------
// Append-only log (in-memory engine; persistence is the caller's concern)
// ---------------------------------------------------------------------------

export class TransparencyLog {
  readonly origin: string;
  #entries: Uint8Array[] = [];
  #leafHashes: Uint8Array[] = [];

  constructor(origin: string) {
    this.origin = validateCosignerName(origin);
  }

  get size(): number {
    return this.#entries.length;
  }

  /** Append one allowlisted public anchor; returns its leaf index. */
  append(entry: AnchorEntry): number {
    const encoded = encodeAnchorEntry(entry);
    this.#entries.push(encoded);
    this.#leafHashes.push(leafHash(encoded));
    return this.#entries.length - 1;
  }

  entry(index: number): AnchorEntry {
    const encoded = this.#entries[index];
    if (!encoded) fail("bad-index", "entry index out of range");
    return decodeAnchorEntry(encoded);
  }

  encodedEntry(index: number): Uint8Array {
    const encoded = this.#entries[index];
    if (!encoded) fail("bad-index", "entry index out of range");
    return encoded.slice();
  }

  leafHashes(): Uint8Array[] {
    return this.#leafHashes.map((hash) => hash.slice());
  }

  rootHash(treeSize: number = this.size): Uint8Array {
    requireSize(treeSize, "tree size");
    if (treeSize > this.size) fail("bad-size", "tree size exceeds log size");
    return merkleTreeHash(this.#leafHashes, 0, treeSize);
  }

  checkpoint(treeSize: number = this.size): Checkpoint {
    return {
      origin: this.origin,
      treeSize,
      rootHash: this.rootHash(treeSize),
      extensionLines: [],
    };
  }

  signedCheckpoint(logSecretKey: Uint8Array, treeSize: number = this.size): string {
    return signCheckpoint(this.checkpoint(treeSize), logSecretKey);
  }

  inclusionProof(index: number, treeSize: number = this.size): Uint8Array[] {
    return inclusionProof(this.#leafHashes, index, treeSize);
  }

  consistencyProof(firstSize: number, secondSize: number = this.size): Uint8Array[] {
    return consistencyProof(this.#leafHashes, firstSize, secondSize);
  }

  tile(level: number, index: number): Uint8Array {
    return tileHashes(this.#leafHashes, level, index);
  }

  entryBundle(index: number): Uint8Array {
    requireSize(index, "entry bundle index");
    const start = index * TILE_WIDTH;
    if (start >= this.size) fail("bad-tile", "entry bundle does not exist for this tree size");
    return encodeEntryBundle(this.#entries.slice(start, start + TILE_WIDTH));
  }

  /** Static resources for the current tree size, as path → bytes. */
  staticResources(logSecretKey: Uint8Array): Map<string, Uint8Array> {
    const resources = new Map<string, Uint8Array>();
    resources.set("checkpoint", utf8(this.signedCheckpoint(logSecretKey)));
    for (const resource of tileResourcesForSize(this.size)) {
      resources.set(
        resource.path,
        resource.path.startsWith("tile/entries/")
          ? this.entryBundle(resource.index)
          : this.tile(resource.level, resource.index),
      );
    }
    return resources;
  }
}

// ---------------------------------------------------------------------------
// Anti-split-view client state
// ---------------------------------------------------------------------------

export interface TrustedCheckpoint {
  origin: string;
  treeSize: number;
  rootHash: Uint8Array;
}

/**
 * Client-side anti-split-view state machine. The trusted checkpoint only
 * moves forward through a verified consistency proof; a smaller size, a
 * same-size different root, or an inconsistent larger checkpoint is a
 * split-view/rollback and is rejected without mutating state.
 */
export class CheckpointVerifier {
  #trusted: TrustedCheckpoint | null;

  constructor(trusted: TrustedCheckpoint | null = null) {
    if (trusted) {
      validateCosignerName(trusted.origin);
      requireSize(trusted.treeSize, "tree size");
      requireHash(trusted.rootHash, "root hash");
      if (trusted.treeSize === 0 && !bytesEqual(trusted.rootHash, emptyTreeRoot())) {
        fail("bad-checkpoint", "size-zero trusted checkpoint must carry the empty-tree root");
      }
    }
    this.#trusted = trusted
      ? { ...trusted, rootHash: trusted.rootHash.slice() }
      : null;
  }

  get trusted(): TrustedCheckpoint | null {
    return this.#trusted ? { ...this.#trusted, rootHash: this.#trusted.rootHash.slice() } : null;
  }

  accept(
    note: string,
    policy: CheckpointPolicy,
    options: {
      consistencyProof?: readonly Uint8Array[];
      /** Explicit trust-on-first-use for the very first checkpoint. */
      allowFirstCheckpoint?: boolean;
    } = {},
  ): VerifiedCheckpoint {
    const verified = verifyCheckpoint(note, policy);
    const { checkpoint } = verified;
    const trusted = this.#trusted;
    if (trusted === null) {
      if (!options.allowFirstCheckpoint) {
        fail("no-trusted-checkpoint", "first checkpoint requires explicit allowFirstCheckpoint");
      }
    } else {
      if (trusted.origin !== checkpoint.origin) {
        fail("wrong-origin", "checkpoint origin differs from trusted origin");
      }
      if (checkpoint.treeSize < trusted.treeSize) {
        fail("split-view", "checkpoint size rolled back below the trusted checkpoint");
      }
      if (checkpoint.treeSize === trusted.treeSize) {
        if (!bytesEqual(checkpoint.rootHash, trusted.rootHash)) {
          fail("split-view", "same-size checkpoint has a different root hash");
        }
      } else {
        if (!options.consistencyProof) {
          fail("missing-consistency-proof", "growing checkpoint needs a consistency proof");
        }
        const consistent = verifyConsistencyProof({
          firstSize: trusted.treeSize,
          firstRootHash: trusted.rootHash,
          secondSize: checkpoint.treeSize,
          secondRootHash: checkpoint.rootHash,
          proof: options.consistencyProof,
        });
        if (!consistent) {
          fail("split-view", "checkpoint is not consistent with the trusted checkpoint");
        }
      }
    }
    this.#trusted = {
      origin: checkpoint.origin,
      treeSize: checkpoint.treeSize,
      rootHash: checkpoint.rootHash.slice(),
    };
    return verified;
  }
}

// ---------------------------------------------------------------------------
// Witness state machine (tlog-witness add-checkpoint, sans HTTP)
// ---------------------------------------------------------------------------

export interface AddCheckpointRequest {
  oldSize: number;
  consistencyProof: Uint8Array[];
  checkpointNote: string;
}

export function encodeAddCheckpointRequest(request: AddCheckpointRequest): string {
  requireSize(request.oldSize, "old size");
  if (request.consistencyProof.length > 63) {
    fail("bad-request", "at most 63 consistency proof lines");
  }
  const lines = [`old ${request.oldSize}`];
  for (const hash of request.consistencyProof) {
    requireHash(hash, "consistency proof hash");
    lines.push(base64Encode(hash));
  }
  return lines.join("\n") + "\n\n" + request.checkpointNote;
}

export function parseAddCheckpointRequest(body: string): AddCheckpointRequest {
  const separator = body.indexOf("\n\n");
  if (separator < 0) fail("bad-request", "add-checkpoint body has no blank-line separator");
  const headerLines = body.slice(0, separator).split("\n");
  const checkpointNote = body.slice(separator + 2);
  const oldMatch = /^old (0|[1-9][0-9]*)$/.exec(headerLines[0] ?? "");
  if (!oldMatch) fail("bad-request", "add-checkpoint old size line is malformed");
  const proofLines = headerLines.slice(1);
  if (proofLines.length > 63) fail("bad-request", "at most 63 consistency proof lines");
  const consistencyProof = proofLines.map((line) => {
    const hash = base64Decode(line);
    requireHash(hash, "consistency proof hash");
    return hash;
  });
  // Validate the embedded checkpoint parses; signature checks happen in Witness.
  parseSignedCheckpoint(checkpointNote);
  return { oldSize: Number(oldMatch[1]), consistencyProof, checkpointNote };
}

export type WitnessResult =
  | { status: 200; cosignatureLine: string }
  | { status: 400 | 403 | 404 | 422; error: string }
  | { status: 409; latestSize: number };

/**
 * A witness for one log: remembers the latest cosigned checkpoint and only
 * cosigns checkpoints consistent with it. State is updated before the
 * cosignature is returned; a production deployment must persist that update
 * atomically before responding (tlog-witness §add-checkpoint), which is the
 * caller's storage concern — this class is the pure decision logic.
 */
export class Witness {
  readonly name: string;
  readonly origin: string;
  #secretKey: Uint8Array;
  #logKey: VerifierKey;
  #latest: TrustedCheckpoint | null = null;

  constructor(args: {
    name: string;
    secretKey: Uint8Array;
    logKey: VerifierKey;
  }) {
    this.name = validateCosignerName(args.name);
    if (!(args.secretKey instanceof Uint8Array) || args.secretKey.length !== 32) {
      fail("bad-key", "witness secret key seed must be 32 bytes");
    }
    if (args.logKey.signatureType !== SIGNATURE_TYPE_LOG) {
      fail("bad-policy", "log key must be an Ed25519 log key (type 0x01)");
    }
    this.#secretKey = args.secretKey.slice();
    this.#logKey = args.logKey;
    this.origin = args.logKey.name;
  }

  get publicKey(): Uint8Array {
    return ed25519.getPublicKey(this.#secretKey);
  }

  get verifierKey(): VerifierKey {
    return makeVerifierKey(this.name, SIGNATURE_TYPE_COSIGNATURE, this.publicKey);
  }

  get latest(): TrustedCheckpoint | null {
    return this.#latest ? { ...this.#latest, rootHash: this.#latest.rootHash.slice() } : null;
  }

  /** Restore persisted state (e.g. after restart) before serving requests. */
  restore(latest: TrustedCheckpoint): void {
    if (latest.origin !== this.origin) fail("wrong-origin", "restored origin mismatch");
    requireSize(latest.treeSize, "tree size");
    requireHash(latest.rootHash, "root hash");
    if (latest.treeSize === 0 && !bytesEqual(latest.rootHash, emptyTreeRoot())) {
      fail("bad-checkpoint", "size-zero restored checkpoint must carry the empty-tree root");
    }
    if (this.#latest && latest.treeSize < this.#latest.treeSize) {
      fail("split-view", "restored checkpoint would roll back witness state");
    }
    this.#latest = { ...latest, rootHash: latest.rootHash.slice() };
  }

  handleAddCheckpoint(body: string, timestamp: number): WitnessResult {
    requireTimestamp(timestamp);
    let request: AddCheckpointRequest;
    try {
      request = parseAddCheckpointRequest(body);
    } catch (error) {
      return { status: 400, error: error instanceof Error ? error.message : "bad request" };
    }
    const parsed = parseSignedCheckpoint(request.checkpointNote);
    const { checkpoint } = parsed;
    if (checkpoint.origin !== this.origin) {
      return { status: 404, error: "unknown log origin" };
    }
    try {
      verifyLogSignature(parsed, this.#logKey);
    } catch {
      return { status: 403, error: "log signature missing or invalid" };
    }
    if (request.oldSize > checkpoint.treeSize) {
      return { status: 400, error: "old size exceeds checkpoint size" };
    }
    const latestSize = this.#latest?.treeSize ?? 0;
    if (request.oldSize !== latestSize) {
      return { status: 409, latestSize };
    }
    if (checkpoint.treeSize === 0 && !bytesEqual(checkpoint.rootHash, emptyTreeRoot())) {
      return { status: 422, error: "size-zero checkpoint root is not the empty-tree root" };
    }
    if (request.oldSize === 0) {
      if (request.consistencyProof.length !== 0) {
        return { status: 422, error: "consistency proof must be empty from size zero" };
      }
    } else if (this.#latest) {
      if (checkpoint.treeSize === this.#latest.treeSize) {
        if (!bytesEqual(checkpoint.rootHash, this.#latest.rootHash)) {
          return { status: 422, error: "same-size checkpoint root mismatch (split view)" };
        }
        if (request.consistencyProof.length !== 0) {
          return { status: 422, error: "consistency proof must be empty at the same size" };
        }
      } else {
        const consistent = verifyConsistencyProof({
          firstSize: this.#latest.treeSize,
          firstRootHash: this.#latest.rootHash,
          secondSize: checkpoint.treeSize,
          secondRootHash: checkpoint.rootHash,
          proof: request.consistencyProof,
        });
        if (!consistent) {
          return { status: 422, error: "consistency proof does not verify (split view)" };
        }
      }
    }
    // Persist-before-respond is the caller's atomic storage step; here the
    // in-memory record moves first, then the cosignature is produced.
    this.#latest = {
      origin: checkpoint.origin,
      treeSize: checkpoint.treeSize,
      rootHash: checkpoint.rootHash.slice(),
    };
    const cosignature = cosignCheckpoint(checkpoint, this.name, this.#secretKey, timestamp);
    return { status: 200, cosignatureLine: formatSignatureLine(cosignature) };
  }
}
