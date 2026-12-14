/**
 * RFC 4998 Evidence Record Syntax (ERS): DER encoding, generation and
 * verification with both renewal modes.
 *
 *   EvidenceRecord ::= SEQUENCE { version INTEGER (1),
 *     digestAlgorithms SEQUENCE OF AlgorithmIdentifier,
 *     cryptoInfos [0] OPTIONAL, encryptionInfo [1] OPTIONAL,
 *     archiveTimeStampSequence ArchiveTimeStampSequence }
 *   ArchiveTimeStamp ::= SEQUENCE { digestAlgorithm [0] OPTIONAL,
 *     attributes [1] OPTIONAL, reducedHashtree [2] OPTIONAL,
 *     timeStamp ContentInfo }   -- RFC 3161 token
 *
 * Hash-tree rules (RFC 4998 §4.2/§4.3): leaves are H(data object); sibling
 * lists are binary-sorted, concatenated and hashed up to the root, which is
 * the timestamp's message imprint. Verification requires the data hash to be
 * a member of the first partial list and each computed parent to be a member
 * of the next list.
 *
 * Renewals (§5.2/§5.3):
 *   - Timestamp renewal: hash the previous timeStamp content, timestamp that
 *     hash, append to the SAME chain (same hash algorithm).
 *   - Hash-tree renewal: h' = H(sorted(H(data), H(previous sequence DER))),
 *     timestamp h' under the new algorithm, start a NEW chain.
 *
 * Every ArchiveTimeStamp's RFC 3161 token is verified through rfc3161.ts
 * with caller-pinned TSA SPKIs — an evidence record never establishes trust
 * by itself. cryptoInfos/encryptionInfo are refused (not silently skipped):
 * encrypted evidence needs its own profile decision.
 */
import { ctx, int, octets, raw, seq, tlv, type Node } from "@/lib/sign/pades/der";
import {
  HASH_LENGTHS,
  HASH_OIDS,
  algorithmIdentifier,
  algorithmOid,
  bytesEqual,
  digest,
  evidenceFail,
  expectTag,
  hashAlgorithmFromOid,
  integerValue,
  nodeChildren,
  parseDer,
  verifyTimeStampToken,
  type HashAlgorithm,
  type VerifiedTimeStamp,
} from "./rfc3161";

export interface ArchiveTimeStamp {
  hashAlgorithm: HashAlgorithm;
  /** Reduced hash tree: partial lists, leaf level first. Empty = plain stamp. */
  reducedHashTree: Uint8Array[][];
  /** RFC 3161 token ContentInfo DER. */
  timeStampToken: Uint8Array;
  /** Full ArchiveTimeStamp DER as encoded (for renewal hashing). */
  der: Uint8Array;
}

export interface EvidenceRecord {
  digestAlgorithms: HashAlgorithm[];
  /** Chains of archive timestamps, oldest first. */
  sequence: ArchiveTimeStamp[][];
  der: Uint8Array;
}

function sortHashes(hashes: readonly Uint8Array[]): Uint8Array[] {
  return [...hashes].sort((a, b) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
    return a.length - b.length;
  });
}
function hashList(alg: HashAlgorithm, hashes: readonly Uint8Array[]): Uint8Array {
  const sorted = sortHashes(hashes);
  const joined = new Uint8Array(sorted.reduce((n, h) => n + h.length, 0));
  let offset = 0;
  for (const hash of sorted) {
    joined.set(hash, offset);
    offset += hash.length;
  }
  return digest(alg, joined);
}

/**
 * Build a reduced hash tree proving `leafHash` among `leafHashes`
 * (binary tree, pairs grouped; an unpaired hash is promoted unchanged).
 * Returns the partial lists and the root to timestamp.
 */
export function buildReducedHashTree(
  alg: HashAlgorithm,
  leafHashes: readonly Uint8Array[],
  leafIndex: number,
): { reducedHashTree: Uint8Array[][]; root: Uint8Array } {
  if (leafHashes.length === 0) evidenceFail("bad-tree", "at least one leaf is required");
  if (leafIndex < 0 || leafIndex >= leafHashes.length)
    evidenceFail("bad-tree", "leaf index out of range");
  for (const hash of leafHashes) {
    if (hash.length !== HASH_LENGTHS[alg]) evidenceFail("bad-tree", "leaf hash length mismatch");
  }
  if (leafHashes.length === 1) {
    return { reducedHashTree: [[leafHashes[0]!.slice()]], root: leafHashes[0]!.slice() };
  }
  const partials: Uint8Array[][] = [];
  let level: Uint8Array[] = leafHashes.map((h) => h.slice());
  let index = leafIndex;
  while (level.length > 1) {
    const groupStart = index - (index % 2);
    const group = level.slice(groupStart, groupStart + 2);
    // RFC 4998 reduction: the first partial list holds the leaf group;
    // higher lists hold only the siblings of the computed parent (the
    // parent itself is recomputed during verification, §4.2 example).
    partials.push(
      partials.length === 0
        ? sortHashes(group)
        : sortHashes(group.filter((_, i) => groupStart + i !== index)),
    );
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const pair = level.slice(i, i + 2);
      next.push(pair.length === 1 ? pair[0]! : hashList(alg, pair));
    }
    index = Math.floor(index / 2);
    level = next;
  }
  return { reducedHashTree: partials, root: level[0]! };
}

/**
 * Walk a reduced hash tree from `leafHash`; returns the root, or throws if
 * the leaf or any computed parent is not a member of its partial list
 * (RFC 4998 §4.3 steps 2–3).
 */
export function reducedHashTreeRoot(
  alg: HashAlgorithm,
  leafHash: Uint8Array,
  reducedHashTree: readonly (readonly Uint8Array[])[],
): Uint8Array {
  if (leafHash.length !== HASH_LENGTHS[alg]) evidenceFail("bad-tree", "leaf hash length mismatch");
  if (reducedHashTree.length === 0) return leafHash.slice();
  let current = leafHash;
  for (const [level, partial] of reducedHashTree.entries()) {
    if (partial.length > 1024) evidenceFail("bad-tree", "partial hash list size out of range");
    for (const hash of partial) {
      if (hash.length !== HASH_LENGTHS[alg])
        evidenceFail("bad-tree", "partial hash length mismatch");
    }
    if (level === 0) {
      // The leaf must be a member of the first partial list (§4.3 step 2).
      if (!partial.some((hash) => bytesEqual(hash, current))) {
        evidenceFail("bad-tree", "data hash is not a member of the first partial list");
      }
      // A single-element first list is the plain-timestamp form: the leaf
      // itself (or a promoted node) continues upward unchanged.
      if (partial.length > 1) current = hashList(alg, partial);
    } else if (partial.length === 0) {
      // Promoted node: no sibling at this level, value carries upward.
      continue;
    } else if (partial.some((hash) => bytesEqual(hash, current))) {
      current = hashList(alg, partial);
    } else {
      // Sibling-only list (RFC 4998 §4.2 example): combine with the
      // computed parent hash, binary-sorted.
      current = hashList(alg, [...partial, current]);
    }
  }
  return current.slice();
}

// --- DER encode ------------------------------------------------------------------

export function encodeArchiveTimeStamp(args: {
  hashAlgorithm: HashAlgorithm;
  reducedHashTree?: readonly (readonly Uint8Array[])[];
  timeStampToken: Uint8Array;
}): Uint8Array {
  const parts: Uint8Array[] = [ctx(0, algorithmIdentifier(HASH_OIDS[args.hashAlgorithm]))];
  if (args.reducedHashTree && args.reducedHashTree.length > 0) {
    // [2] IMPLICIT SEQUENCE OF PartialHashtree; each PartialHashtree is a
    // SEQUENCE OF OCTET STRING.
    const partials = args.reducedHashTree.map((partial) => seq(...partial.map((h) => octets(h))));
    parts.push(tlv(0xa2, concatBytes(partials)));
  }
  parts.push(args.timeStampToken);
  return seq(...parts);
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function buildEvidenceRecord(
  chains: readonly (readonly ArchiveTimeStamp[])[],
): EvidenceRecord {
  if (chains.length === 0 || chains.some((chain) => chain.length === 0)) {
    evidenceFail("bad-record", "evidence record needs at least one non-empty chain");
  }
  const algorithms: HashAlgorithm[] = [];
  for (const chain of chains) {
    for (const stamp of chain)
      if (!algorithms.includes(stamp.hashAlgorithm)) algorithms.push(stamp.hashAlgorithm);
  }
  const sequenceDer = seq(...chains.map((chain) => seq(...chain.map((stamp) => stamp.der))));
  const der = seq(
    int(1),
    seq(...algorithms.map((alg) => algorithmIdentifier(HASH_OIDS[alg]))),
    sequenceDer,
  );
  return {
    digestAlgorithms: algorithms,
    sequence: chains.map((chain) => [...chain]),
    der,
  };
}

/** DER of just the ArchiveTimeStampSequence (hash-tree renewal input). */
export function archiveTimeStampSequenceDer(record: EvidenceRecord): Uint8Array {
  return seq(...record.sequence.map((chain) => seq(...chain.map((stamp) => stamp.der))));
}

// --- DER parse ---------------------------------------------------------------------

function parseArchiveTimeStamp(node: Node): ArchiveTimeStamp {
  const fields = nodeChildren(expectTag(node, 0x30, "ArchiveTimeStamp"), "ArchiveTimeStamp");
  if (fields.length < 1 || fields.length > 4)
    evidenceFail("bad-record", "malformed ArchiveTimeStamp");
  let hashAlgorithm: HashAlgorithm | null = null;
  let reducedHashTree: Uint8Array[][] = [];
  let token: Node | null = null;
  for (const field of fields) {
    if (field.tag === 0xa0) {
      const inner = nodeChildren(field, "digestAlgorithm [0]");
      // [0] may wrap the AlgorithmIdentifier explicitly or carry it
      // implicitly; accept the explicit form we emit and the implicit form
      // other encoders produce (SEQUENCE content directly under [0]).
      const algNode = inner.length === 1 && inner[0]!.tag === 0x30 ? inner[0]! : field;
      const alg =
        algNode === field
          ? algorithmOid({ ...field, tag: 0x30 }, "digestAlgorithm")
          : algorithmOid(algNode, "digestAlgorithm");
      hashAlgorithm = hashAlgorithmFromOid(alg.oid);
      if (!hashAlgorithm) evidenceFail("bad-record", `unsupported digest algorithm ${alg.oid}`);
    } else if (field.tag === 0xa1) {
      evidenceFail("bad-record", "ArchiveTimeStamp attributes are not in the ROUT ERS profile");
    } else if (field.tag === 0xa2) {
      reducedHashTree = nodeChildren(field, "reducedHashtree [2]").map((partial) =>
        nodeChildren(expectTag(partial, 0x30, "PartialHashtree"), "PartialHashtree").map((hash) =>
          contentOfOctetString(hash),
        ),
      );
    } else if (field.tag === 0x30) {
      if (token) evidenceFail("bad-record", "duplicate timeStamp field");
      token = field;
    } else {
      evidenceFail("bad-record", `unexpected ArchiveTimeStamp tag 0x${field.tag.toString(16)}`);
    }
  }
  if (!token) evidenceFail("bad-record", "ArchiveTimeStamp without timeStamp");
  if (!hashAlgorithm) {
    evidenceFail("bad-record", "digestAlgorithm must be explicit in the ROUT ERS profile");
  }
  return {
    hashAlgorithm: hashAlgorithm!,
    reducedHashTree,
    timeStampToken: raw(token!).slice(),
    der: raw(node).slice(),
  };
}

function contentOfOctetString(node: Node): Uint8Array {
  expectTag(node, 0x04, "hash value");
  return node.bytes.slice(node.start + node.headerLen, node.start + node.headerLen + node.len);
}

export function parseEvidenceRecord(der: Uint8Array): EvidenceRecord {
  const root = parseDer(der, "EvidenceRecord");
  const fields = nodeChildren(expectTag(root, 0x30, "EvidenceRecord"), "EvidenceRecord");
  if (fields.length < 3) evidenceFail("bad-record", "EvidenceRecord too short");
  if (integerValue(fields[0]!, "EvidenceRecord version") !== 1n) {
    evidenceFail("bad-record", "EvidenceRecord version must be 1");
  }
  const algNodes = nodeChildren(
    expectTag(fields[1]!, 0x30, "digestAlgorithms"),
    "digestAlgorithms",
  );
  const digestAlgorithms = algNodes.map((node) => {
    const alg = hashAlgorithmFromOid(algorithmOid(node, "digestAlgorithms entry").oid);
    if (!alg) evidenceFail("bad-record", "unsupported digest algorithm in EvidenceRecord");
    return alg!;
  });
  let sequenceNode: Node | null = null;
  for (const field of fields.slice(2)) {
    if (field.tag === 0xa0 || field.tag === 0xa1) {
      evidenceFail("bad-record", "cryptoInfos/encryptionInfo are not in the ROUT ERS profile");
    } else if (field.tag === 0x30 && !sequenceNode) {
      sequenceNode = field;
    } else {
      evidenceFail("bad-record", "unexpected EvidenceRecord field");
    }
  }
  if (!sequenceNode) evidenceFail("bad-record", "missing archiveTimeStampSequence");
  const chains = nodeChildren(sequenceNode!, "archiveTimeStampSequence").map((chainNode) =>
    nodeChildren(expectTag(chainNode, 0x30, "ArchiveTimeStampChain"), "ArchiveTimeStampChain").map(
      parseArchiveTimeStamp,
    ),
  );
  if (chains.length === 0 || chains.some((chain) => chain.length === 0)) {
    evidenceFail("bad-record", "empty archive timestamp sequence");
  }
  for (const chain of chains) {
    const alg = chain[0]!.hashAlgorithm;
    if (chain.some((stamp) => stamp.hashAlgorithm !== alg)) {
      evidenceFail(
        "bad-record",
        "all stamps in a chain must use the same hash algorithm (RFC 4998 §5.1)",
      );
    }
    if (!digestAlgorithms.includes(alg)) {
      evidenceFail("bad-record", "chain hash algorithm not declared in digestAlgorithms");
    }
  }
  return { digestAlgorithms, sequence: chains, der: der.slice() };
}

// --- Generation + renewal ------------------------------------------------------------

/** A timestamp source: given a root digest, return a verified token DER. */
export type TimeStampSource = (args: {
  hashAlgorithm: HashAlgorithm;
  digest: Uint8Array;
}) => Promise<Uint8Array>;

/**
 * Create the initial evidence record for one data object among a group.
 * `stamp` must return an RFC 3161 token over the supplied root digest; the
 * token is verified here against the pinned TSA keys before it is embedded.
 */
export async function createEvidenceRecord(args: {
  dataObjects: readonly Uint8Array[];
  objectIndex: number;
  hashAlgorithm: HashAlgorithm;
  stamp: TimeStampSource;
  trustedSpkiSha256: readonly string[];
  now?: Date;
}): Promise<EvidenceRecord> {
  const leafHashes = args.dataObjects.map((data) => digest(args.hashAlgorithm, data));
  const { reducedHashTree, root } = buildReducedHashTree(
    args.hashAlgorithm,
    leafHashes,
    args.objectIndex,
  );
  const token = await args.stamp({ hashAlgorithm: args.hashAlgorithm, digest: root });
  await verifyTimeStampToken(token, {
    expectedHashAlgorithm: args.hashAlgorithm,
    expectedDigest: root,
    trustedSpkiSha256: args.trustedSpkiSha256,
    now: args.now,
  });
  const stampDer = encodeArchiveTimeStamp({
    hashAlgorithm: args.hashAlgorithm,
    reducedHashTree,
    timeStampToken: token,
  });
  return buildEvidenceRecord([
    [{ hashAlgorithm: args.hashAlgorithm, reducedHashTree, timeStampToken: token, der: stampDer }],
  ]);
}

/**
 * Timestamp renewal (RFC 4998 §5.2): hash the previous timeStamp content and
 * timestamp that hash, appended to the same chain, same hash algorithm.
 */
export async function renewTimestamp(args: {
  record: EvidenceRecord;
  stamp: TimeStampSource;
  trustedSpkiSha256: readonly string[];
  now?: Date;
}): Promise<EvidenceRecord> {
  const chains = args.record.sequence.map((chain) => [...chain]);
  const lastChain = chains[chains.length - 1]!;
  const previous = lastChain[lastChain.length - 1]!;
  const alg = previous.hashAlgorithm;
  const leaf = digest(alg, previous.timeStampToken);
  const token = await args.stamp({ hashAlgorithm: alg, digest: leaf });
  await verifyTimeStampToken(token, {
    expectedHashAlgorithm: alg,
    expectedDigest: leaf,
    trustedSpkiSha256: args.trustedSpkiSha256,
    now: args.now,
  });
  const reducedHashTree = [[leaf]];
  lastChain.push({
    hashAlgorithm: alg,
    reducedHashTree,
    timeStampToken: token,
    der: encodeArchiveTimeStamp({ hashAlgorithm: alg, reducedHashTree, timeStampToken: token }),
  });
  return buildEvidenceRecord(chains);
}

/**
 * Hash-tree renewal (RFC 4998 §5.2): re-hash the data object and the whole
 * previous sequence under the new algorithm; h' = H(sorted(H(data),
 * H(previous sequence DER))) becomes the leaf of a new chain.
 */
export async function renewHashTree(args: {
  record: EvidenceRecord;
  dataObject: Uint8Array;
  newHashAlgorithm: HashAlgorithm;
  stamp: TimeStampSource;
  trustedSpkiSha256: readonly string[];
  now?: Date;
}): Promise<EvidenceRecord> {
  const alg = args.newHashAlgorithm;
  const dataHash = digest(alg, args.dataObject);
  const sequenceHash = digest(alg, archiveTimeStampSequenceDer(args.record));
  const leaf = hashList(alg, [dataHash, sequenceHash]);
  const token = await args.stamp({ hashAlgorithm: alg, digest: leaf });
  await verifyTimeStampToken(token, {
    expectedHashAlgorithm: alg,
    expectedDigest: leaf,
    trustedSpkiSha256: args.trustedSpkiSha256,
    now: args.now,
  });
  const reducedHashTree = [[leaf]];
  const chains = args.record.sequence.map((chain) => [...chain]);
  chains.push([
    {
      hashAlgorithm: alg,
      reducedHashTree,
      timeStampToken: token,
      der: encodeArchiveTimeStamp({ hashAlgorithm: alg, reducedHashTree, timeStampToken: token }),
    },
  ]);
  return buildEvidenceRecord(chains);
}

// --- Verification ----------------------------------------------------------------------

export interface VerifiedEvidence {
  /** genTime of the first (initial) archive timestamp. */
  initialTime: Date;
  /** genTime of the most recent archive timestamp. */
  latestTime: Date;
  chains: number;
  stamps: number;
  timestamps: VerifiedTimeStamp[];
}

/**
 * Verify an evidence record for one data object (RFC 4998 §5.3): initial
 * stamp binds the data hash, each timestamp renewal binds the previous
 * token, each hash-tree renewal binds data + previous sequence, genTimes
 * are non-decreasing, and every token verifies against the pinned TSA keys.
 */
export async function verifyEvidenceRecord(args: {
  record: EvidenceRecord | Uint8Array;
  dataObject: Uint8Array;
  trustedSpkiSha256: readonly string[];
  now?: Date;
}): Promise<VerifiedEvidence> {
  const record = args.record instanceof Uint8Array ? parseEvidenceRecord(args.record) : args.record;
  const timestamps: VerifiedTimeStamp[] = [];
  let previousGenTime: Date | null = null;

  const checkStamp = async (
    stamp: ArchiveTimeStamp,
    leafHash: Uint8Array,
  ): Promise<VerifiedTimeStamp> => {
    const root = reducedHashTreeRoot(stamp.hashAlgorithm, leafHash, stamp.reducedHashTree);
    const verified = await verifyTimeStampToken(stamp.timeStampToken, {
      expectedHashAlgorithm: stamp.hashAlgorithm,
      expectedDigest: root,
      trustedSpkiSha256: args.trustedSpkiSha256,
      now: args.now,
    });
    if (previousGenTime && verified.genTime < previousGenTime) {
      evidenceFail("bad-chain", "archive timestamps must be ordered ascending by time");
    }
    previousGenTime = verified.genTime;
    timestamps.push(verified);
    return verified;
  };

  for (const [chainIndex, chain] of record.sequence.entries()) {
    for (const [stampIndex, stamp] of chain.entries()) {
      let leaf: Uint8Array;
      if (chainIndex === 0 && stampIndex === 0) {
        leaf = digest(stamp.hashAlgorithm, args.dataObject);
      } else if (stampIndex > 0) {
        // Timestamp renewal: leaf = H(previous timeStamp content).
        leaf = digest(stamp.hashAlgorithm, chain[stampIndex - 1]!.timeStampToken);
      } else {
        // Hash-tree renewal: leaf = H(sorted(H(data), H(previous sequence))).
        const previousSequence = buildEvidenceRecord(record.sequence.slice(0, chainIndex));
        const dataHash = digest(stamp.hashAlgorithm, args.dataObject);
        const sequenceHash = digest(
          stamp.hashAlgorithm,
          archiveTimeStampSequenceDer(previousSequence),
        );
        leaf = hashList(stamp.hashAlgorithm, [dataHash, sequenceHash]);
      }
      await checkStamp(stamp, leaf);
    }
  }
  return {
    initialTime: timestamps[0]!.genTime,
    latestTime: timestamps[timestamps.length - 1]!.genTime,
    chains: record.sequence.length,
    stamps: timestamps.length,
    timestamps,
  };
}
