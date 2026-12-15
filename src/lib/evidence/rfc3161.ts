/**
 * RFC 3161 Time-Stamp Protocol client + verifier (fail-closed).
 *
 * Trust model: the caller pins the TSA signing key by SHA-256 fingerprint of
 * its SubjectPublicKeyInfo (`trustedSpkiSha256`). The token must embed a
 * certificate carrying exactly that SPKI, the CMS signature must verify with
 * that key, the message imprint / nonce / policy must match the request, and
 * the certificate validity window must contain `genTime`. Certificate-chain
 * building, revocation (CRL/OCSP) and qualified-TSA status are deliberately
 * NOT claimed here: pinning is the trust anchor, and a QTSP chain profile is
 * a separate activation decision. Anything unparseable or unexpected is
 * rejected, never ignored.
 *
 * Supported TSA signature algorithms: Ed25519, ML-DSA-65 (RFC 9881 OID,
 * parameters absent), ECDSA with SHA-256/384/512 (P-256/P-384/P-521), and
 * RSA PKCS#1 v1.5 / RSA-PSS with SHA-256/384/512 (via WebCrypto).
 * Hash algorithms for imprints: SHA-256/384/512 only (no SHA-1).
 *
 * The HTTP client only speaks https, refuses redirects, caps the response,
 * and verifies the token before returning it. Server-side callers must pass
 * the pinned egress guard as `fetchImpl` (see src/lib/AGENTS.md); the TSA URL
 * is operator configuration, never user input.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import {
  OID,
  bool,
  children,
  concat,
  content,
  int,
  oid,
  oidString,
  octets,
  parse,
  raw,
  seq,
  type Node,
} from "@/lib/sign/pades/der";

export type HashAlgorithm = "sha256" | "sha384" | "sha512";

export const HASH_OIDS: Record<HashAlgorithm, string> = {
  sha256: OID.sha256,
  sha384: OID.sha384,
  sha512: OID.sha512,
};
export const HASH_LENGTHS: Record<HashAlgorithm, number> = { sha256: 32, sha384: 48, sha512: 64 };

export class EvidenceError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "EvidenceError";
    this.code = code;
  }
}
export function evidenceFail(code: string, message: string): never {
  throw new EvidenceError(code, message);
}

export function digest(alg: HashAlgorithm, data: Uint8Array): Uint8Array {
  return alg === "sha256" ? sha256(data) : alg === "sha384" ? sha384(data) : sha512(data);
}
export function hashAlgorithmFromOid(oidValue: string): HashAlgorithm | null {
  for (const [alg, value] of Object.entries(HASH_OIDS))
    if (value === oidValue) return alg as HashAlgorithm;
  return null;
}
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
export function fromHex(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) evidenceFail("bad-hex", "invalid hex");
  return Uint8Array.from({ length: hex.length / 2 }, (_, i) =>
    parseInt(hex.slice(i * 2, i * 2 + 2), 16),
  );
}

// --- DER reading helpers -------------------------------------------------------

export function expectTag(node: Node, tag: number, what: string): Node {
  if (node.tag !== tag)
    evidenceFail(
      "bad-der",
      `${what}: expected tag 0x${tag.toString(16)}, got 0x${node.tag.toString(16)}`,
    );
  return node;
}
export function nodeChildren(node: Node, what: string): Node[] {
  try {
    return children(node);
  } catch {
    return evidenceFail("bad-der", `${what}: malformed constructed value`);
  }
}
export function parseDer(bytes: Uint8Array, what: string): Node {
  try {
    return parse(bytes);
  } catch {
    return evidenceFail("bad-der", `${what}: not a single DER element`);
  }
}
export function integerValue(node: Node, what: string): bigint {
  expectTag(node, 0x02, what);
  const bytes = content(node);
  if (bytes.length === 0 || bytes.length > 64)
    evidenceFail("bad-der", `${what}: integer out of range`);
  if (bytes[0]! & 0x80) evidenceFail("bad-der", `${what}: negative integer not allowed here`);
  if (bytes.length > 1 && bytes[0] === 0 && !(bytes[1]! & 0x80)) {
    evidenceFail("bad-der", `${what}: non-minimal integer encoding`);
  }
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}
/** AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL } */
export function algorithmOid(node: Node, what: string): { oid: string; parameters: Node | null } {
  expectTag(node, 0x30, what);
  const parts = nodeChildren(node, what);
  if (parts.length < 1 || parts.length > 2)
    evidenceFail("bad-der", `${what}: malformed AlgorithmIdentifier`);
  let oidValue: string;
  try {
    oidValue = oidString(parts[0]!);
  } catch {
    return evidenceFail("bad-der", `${what}: malformed algorithm OID`);
  }
  return { oid: oidValue!, parameters: parts[1] ?? null };
}
export function algorithmIdentifier(oidValue: string, parameters?: Uint8Array): Uint8Array {
  return parameters ? seq(oid(oidValue), parameters) : seq(oid(oidValue));
}

/** Parse GeneralizedTime (YYYYMMDDHHMMSS[.fff]Z) strictly, UTC only. */
export function parseGeneralizedTime(node: Node, what: string): Date {
  expectTag(node, 0x18, what);
  const text = new TextDecoder().decode(content(node));
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/.exec(text);
  if (!match) evidenceFail("bad-time", `${what}: GeneralizedTime must be UTC with Z`);
  const [, y, mo, d, h, mi, s] = match as unknown as string[];
  const date = new Date(Date.UTC(+y!, +mo! - 1, +d!, +h!, +mi!, +s!));
  if (
    date.getUTCFullYear() !== +y! ||
    date.getUTCMonth() !== +mo! - 1 ||
    date.getUTCDate() !== +d! ||
    date.getUTCHours() !== +h! ||
    date.getUTCMinutes() !== +mi! ||
    date.getUTCSeconds() !== +s!
  ) {
    evidenceFail("bad-time", `${what}: invalid calendar time`);
  }
  return date;
}
/** Parse UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime, UTC only. */
export function parseCertTime(node: Node, what: string): Date {
  if (node.tag === 0x18) return parseGeneralizedTime(node, what);
  expectTag(node, 0x17, what);
  const text = new TextDecoder().decode(content(node));
  const match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
  if (!match) evidenceFail("bad-time", `${what}: UTCTime must be UTC with Z`);
  const [, yy, mo, d, h, mi, s] = match as unknown as string[];
  const year = +yy! < 50 ? 2000 + +yy! : 1900 + +yy!;
  const date = new Date(Date.UTC(year, +mo! - 1, +d!, +h!, +mi!, +s!));
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== +mo! - 1 ||
    date.getUTCDate() !== +d!
  ) {
    evidenceFail("bad-time", `${what}: invalid calendar time`);
  }
  return date;
}

// --- Request -------------------------------------------------------------------

export interface TimeStampRequestOptions {
  hashAlgorithm: HashAlgorithm;
  /** Message imprint digest (length must match the algorithm). */
  digest: Uint8Array;
  nonce?: bigint;
  policyOid?: string;
  certReq?: boolean;
}

export function buildTimeStampRequest(opts: TimeStampRequestOptions): Uint8Array {
  if (opts.digest.length !== HASH_LENGTHS[opts.hashAlgorithm]) {
    evidenceFail("bad-imprint", "digest length does not match hash algorithm");
  }
  const parts: Uint8Array[] = [
    int(1),
    seq(algorithmIdentifier(HASH_OIDS[opts.hashAlgorithm]), octets(opts.digest)),
  ];
  if (opts.policyOid) parts.push(oid(opts.policyOid));
  if (opts.nonce !== undefined) {
    if (opts.nonce < 0n) evidenceFail("bad-nonce", "nonce must be non-negative");
    parts.push(int(opts.nonce));
  }
  parts.push(bool(opts.certReq ?? true));
  return seq(...parts);
}

/** Fresh 128-bit nonce from the platform CSPRNG. */
export function randomNonce(): bigint {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

// --- Token verification ----------------------------------------------------------

export interface TimeStampVerifyOptions {
  expectedHashAlgorithm: HashAlgorithm;
  expectedDigest: Uint8Array;
  expectedNonce?: bigint;
  policyOid?: string;
  /** Pinned TSA SPKI SHA-256 fingerprints (hex). At least one required. */
  trustedSpkiSha256: readonly string[];
  now?: Date;
  /** Reject tokens older than this many seconds (freshness for new stamps). */
  maxAgeSeconds?: number;
  maxFutureSeconds?: number;
}

export interface VerifiedTimeStamp {
  genTime: Date;
  serialHex: string;
  policyOid: string;
  nonce: bigint | null;
  hashAlgorithm: HashAlgorithm;
  digest: Uint8Array;
  tsaSpkiSha256: string;
  signatureAlgorithmOid: string;
  /** Raw ContentInfo DER of the token, for embedding (ERS/PAdES). */
  tokenDer: Uint8Array;
}

export interface ParsedCertificate {
  raw: Uint8Array;
  issuerRaw: Uint8Array;
  serial: bigint;
  notBefore: Date;
  notAfter: Date;
  spkiRaw: Uint8Array;
  spkiAlgorithmOid: string;
  spkiParameters: Node | null;
  publicKeyBytes: Uint8Array;
}

export function parseCertificate(node: Node): ParsedCertificate {
  expectTag(node, 0x30, "certificate");
  const parts = nodeChildren(node, "certificate");
  if (parts.length !== 3)
    evidenceFail("bad-cert", "certificate must have tbs/signatureAlgorithm/signatureValue");
  const tbs = expectTag(parts[0]!, 0x30, "tbsCertificate");
  const fields = nodeChildren(tbs, "tbsCertificate");
  let i = 0;
  if (fields[0]?.tag === 0xa0) i = 1; // version [0] EXPLICIT
  const serial = integerValue(fields[i]!, "certificate serial");
  i += 2; // signature algorithm, then issuer
  const issuer = fields[i]!;
  i += 1;
  const validity = nodeChildren(expectTag(fields[i]!, 0x30, "validity"), "validity");
  if (validity.length !== 2) evidenceFail("bad-cert", "validity must have notBefore/notAfter");
  i += 1;
  i += 1; // subject
  const spki = expectTag(fields[i]!, 0x30, "subjectPublicKeyInfo");
  const spkiParts = nodeChildren(spki, "subjectPublicKeyInfo");
  if (spkiParts.length !== 2) evidenceFail("bad-cert", "malformed subjectPublicKeyInfo");
  const alg = algorithmOid(spkiParts[0]!, "SPKI algorithm");
  const bitString = expectTag(spkiParts[1]!, 0x03, "subjectPublicKey");
  const bitContent = content(bitString);
  if (bitContent.length < 1 || bitContent[0] !== 0) {
    evidenceFail("bad-cert", "subjectPublicKey must have zero unused bits");
  }
  return {
    raw: raw(node).slice(),
    issuerRaw: raw(issuer).slice(),
    serial,
    notBefore: parseCertTime(validity[0]!, "notBefore"),
    notAfter: parseCertTime(validity[1]!, "notAfter"),
    spkiRaw: raw(spki).slice(),
    spkiAlgorithmOid: alg.oid,
    spkiParameters: alg.parameters,
    publicKeyBytes: bitContent.slice(1),
  };
}

const ECDSA_OIDS: Record<string, HashAlgorithm> = {
  [OID.ecdsaWithSHA256]: "sha256",
  [OID.ecdsaWithSHA384]: "sha384",
  [OID.ecdsaWithSHA512]: "sha512",
};
const RSA_OIDS: Record<string, HashAlgorithm> = {
  [OID.sha256WithRSA]: "sha256",
  [OID.sha384WithRSA]: "sha384",
  [OID.sha512WithRSA]: "sha512",
};

export async function verifyCmsSignature(args: {
  signatureAlgorithmOid: string;
  signatureAlgorithmParameters: Node | null;
  digestAlgorithm: HashAlgorithm;
  signedBytes: Uint8Array;
  signature: Uint8Array;
  cert: ParsedCertificate;
}): Promise<boolean> {
  const { signatureAlgorithmOid: algOid, cert, signature, signedBytes } = args;
  try {
    if (algOid === OID.ed25519) {
      if (
        cert.spkiAlgorithmOid !== OID.ed25519 ||
        cert.publicKeyBytes.length !== 32 ||
        signature.length !== 64
      )
        return false;
      return ed25519.verify(signature, signedBytes, cert.publicKeyBytes, { zip215: false });
    }
    if (algOid === OID.mlDsa65) {
      // RFC 9881: parameters absent, 1952-byte key, 3309-byte signature.
      if (args.signatureAlgorithmParameters !== null) return false;
      if (
        cert.spkiAlgorithmOid !== OID.mlDsa65 ||
        cert.publicKeyBytes.length !== 1952 ||
        signature.length !== 3309
      )
        return false;
      return ml_dsa65.verify(signature, signedBytes, cert.publicKeyBytes);
    }
    if (algOid in ECDSA_OIDS) {
      if (ECDSA_OIDS[algOid] !== args.digestAlgorithm) return false;
      if (cert.spkiAlgorithmOid !== OID.ecPublicKey || !cert.spkiParameters) return false;
      const curveOid = oidString(cert.spkiParameters);
      const curve =
        curveOid === OID.p256
          ? p256
          : curveOid === OID.p384
            ? p384
            : curveOid === OID.p521
              ? p521
              : null;
      if (!curve) return false;
      const sigNode = parseDer(signature, "ECDSA signature");
      const rs = nodeChildren(expectTag(sigNode, 0x30, "ECDSA signature"), "ECDSA signature");
      if (rs.length !== 2) return false;
      const size = curveOid === OID.p256 ? 32 : curveOid === OID.p384 ? 48 : 66;
      const rawSig = new Uint8Array(size * 2);
      for (const [index, part] of rs.entries()) {
        const value = integerValue(part, "ECDSA r/s");
        const hex = value.toString(16).padStart(size * 2, "0");
        if (hex.length > size * 2) return false;
        rawSig.set(fromHex(hex), index * size);
      }
      return curve.verify(rawSig, digest(args.digestAlgorithm, signedBytes), cert.publicKeyBytes, {
        prehash: false,
      });
    }
    if (algOid in RSA_OIDS || algOid === OID.rsaPss) {
      if (cert.spkiAlgorithmOid !== OID.rsaEncryption) return false;
      const hash = algOid === OID.rsaPss ? args.digestAlgorithm : RSA_OIDS[algOid]!;
      if (algOid !== OID.rsaPss && hash !== args.digestAlgorithm) return false;
      const key = await crypto.subtle.importKey(
        "spki",
        cert.spkiRaw as BufferSource,
        {
          name: algOid === OID.rsaPss ? "RSA-PSS" : "RSASSA-PKCS1-v1_5",
          hash: `SHA-${hash.slice(3)}`,
        },
        false,
        ["verify"],
      );
      const params =
        algOid === OID.rsaPss
          ? { name: "RSA-PSS", saltLength: HASH_LENGTHS[hash] }
          : { name: "RSASSA-PKCS1-v1_5" };
      return await crypto.subtle.verify(
        params,
        key,
        signature as BufferSource,
        signedBytes as BufferSource,
      );
    }
    return false;
  } catch {
    return false;
  }
}

/** Parse + verify a TimeStampToken (CMS ContentInfo). Throws EvidenceError. */
export async function verifyTimeStampToken(
  tokenDer: Uint8Array,
  opts: TimeStampVerifyOptions,
): Promise<VerifiedTimeStamp> {
  if (opts.trustedSpkiSha256.length === 0)
    evidenceFail("bad-policy", "at least one pinned TSA SPKI is required");
  if (opts.expectedDigest.length !== HASH_LENGTHS[opts.expectedHashAlgorithm]) {
    evidenceFail("bad-imprint", "expected digest length mismatch");
  }
  const trusted = new Set(opts.trustedSpkiSha256.map((h) => h.toLowerCase()));
  const contentInfo = parseDer(tokenDer, "timeStampToken");
  const ciParts = nodeChildren(expectTag(contentInfo, 0x30, "ContentInfo"), "ContentInfo");
  if (ciParts.length !== 2 || oidString(ciParts[0]!) !== OID.signedData) {
    evidenceFail("bad-token", "token is not CMS SignedData");
  }
  const explicit = expectTag(ciParts[1]!, 0xa0, "SignedData [0]");
  const signedDataNodes = nodeChildren(explicit, "SignedData [0]");
  if (signedDataNodes.length !== 1) evidenceFail("bad-token", "malformed SignedData wrapper");
  const signedData = nodeChildren(expectTag(signedDataNodes[0]!, 0x30, "SignedData"), "SignedData");
  if (signedData.length < 4) evidenceFail("bad-token", "SignedData too short");
  integerValue(signedData[0]!, "SignedData version");
  expectTag(signedData[1]!, 0x31, "digestAlgorithms");
  const encap = nodeChildren(
    expectTag(signedData[2]!, 0x30, "encapContentInfo"),
    "encapContentInfo",
  );
  if (encap.length !== 2 || oidString(encap[0]!) !== OID.tstInfo) {
    evidenceFail("bad-token", "encapsulated content is not TSTInfo");
  }
  const eContentWrap = nodeChildren(expectTag(encap[1]!, 0xa0, "eContent [0]"), "eContent [0]");
  if (eContentWrap.length !== 1) evidenceFail("bad-token", "malformed eContent");
  const tstInfoDer = content(expectTag(eContentWrap[0]!, 0x04, "eContent octet string")).slice();

  let certificates: ParsedCertificate[] = [];
  let signerInfos: Node | null = null;
  for (const field of signedData.slice(3)) {
    if (field.tag === 0xa0) {
      certificates = nodeChildren(field, "certificates").map(parseCertificate);
    } else if (field.tag === 0xa1) {
      // CRLs may be present; revocation is not evaluated under SPKI pinning.
      continue;
    } else if (field.tag === 0x31) {
      signerInfos = field;
    } else {
      evidenceFail("bad-token", `unexpected SignedData field tag 0x${field.tag.toString(16)}`);
    }
  }
  if (!signerInfos) evidenceFail("bad-token", "no signerInfos");
  const signers = nodeChildren(signerInfos!, "signerInfos");
  if (signers.length !== 1) evidenceFail("bad-token", "exactly one TSA signer is required");

  // TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber,
  //   genTime, accuracy OPTIONAL, ordering OPTIONAL, nonce OPTIONAL,
  //   tsa [0] OPTIONAL, extensions [1] OPTIONAL }
  const tst = nodeChildren(expectTag(parseDer(tstInfoDer, "TSTInfo"), 0x30, "TSTInfo"), "TSTInfo");
  if (tst.length < 5) evidenceFail("bad-token", "TSTInfo too short");
  if (integerValue(tst[0]!, "TSTInfo version") !== 1n)
    evidenceFail("bad-token", "TSTInfo version must be 1");
  const policyOid = oidString(tst[1]!);
  if (opts.policyOid && policyOid !== opts.policyOid)
    evidenceFail("bad-policy", "TSA policy OID mismatch");
  const imprint = nodeChildren(expectTag(tst[2]!, 0x30, "messageImprint"), "messageImprint");
  if (imprint.length !== 2) evidenceFail("bad-token", "malformed messageImprint");
  const imprintAlg = algorithmOid(imprint[0]!, "imprint algorithm");
  const imprintHash = hashAlgorithmFromOid(imprintAlg.oid);
  if (!imprintHash) evidenceFail("bad-imprint", `unsupported imprint hash ${imprintAlg.oid}`);
  const imprintDigest = content(expectTag(imprint[1]!, 0x04, "hashedMessage"));
  if (
    imprintHash !== opts.expectedHashAlgorithm ||
    !bytesEqual(imprintDigest, opts.expectedDigest)
  ) {
    evidenceFail("bad-imprint", "message imprint does not match the expected digest");
  }
  const serial = integerValue(tst[3]!, "serialNumber");
  const genTime = parseGeneralizedTime(tst[4]!, "genTime");
  let nonce: bigint | null = null;
  for (const field of tst.slice(5)) {
    if (field.tag === 0x02) nonce = integerValue(field, "nonce");
    else if (field.tag === 0x30 || field.tag === 0x01 || field.tag === 0xa0 || field.tag === 0xa1)
      continue;
    else evidenceFail("bad-token", `unexpected TSTInfo field tag 0x${field.tag.toString(16)}`);
  }
  if (opts.expectedNonce !== undefined && nonce !== opts.expectedNonce) {
    evidenceFail("bad-nonce", "timestamp nonce does not match the request");
  }
  const now = opts.now ?? new Date();
  if (genTime.getTime() > now.getTime() + (opts.maxFutureSeconds ?? 300) * 1000) {
    evidenceFail("bad-time", "genTime is in the future");
  }
  if (
    opts.maxAgeSeconds !== undefined &&
    genTime.getTime() < now.getTime() - opts.maxAgeSeconds * 1000
  ) {
    evidenceFail("stale", "timestamp is older than the freshness window");
  }

  // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm,
  //   signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature,
  //   unsignedAttrs [1] IMPLICIT OPTIONAL }
  const signer = nodeChildren(expectTag(signers[0]!, 0x30, "SignerInfo"), "SignerInfo");
  if (signer.length < 5) evidenceFail("bad-token", "SignerInfo too short");
  const signerVersion = integerValue(signer[0]!, "SignerInfo version");
  const digestAlgInfo = algorithmOid(signer[2]!, "SignerInfo digestAlgorithm");
  const cmsDigest = hashAlgorithmFromOid(digestAlgInfo.oid);
  if (!cmsDigest) evidenceFail("bad-token", `unsupported CMS digest ${digestAlgInfo.oid}`);

  let index = 3;
  let signedAttrs: Node | null = null;
  if (signer[index]?.tag === 0xa0) {
    signedAttrs = signer[index]!;
    index += 1;
  }
  const sigAlg = algorithmOid(signer[index]!, "signatureAlgorithm");
  index += 1;
  const signature = content(expectTag(signer[index]!, 0x04, "signature")).slice();

  let signedBytes: Uint8Array;
  if (signedAttrs) {
    const attrs = nodeChildren(signedAttrs, "signedAttrs");
    // DER SET OF must be sorted; the signature input is the SET OF encoding
    // (tag 0x31), not the [0] IMPLICIT tag carried in the message.
    const attrRaws = attrs.map((a) => raw(a));
    for (let i = 1; i < attrRaws.length; i++) {
      const a = attrRaws[i - 1]!;
      const b = attrRaws[i]!;
      let cmp = 0;
      for (let j = 0; j < Math.min(a.length, b.length) && cmp === 0; j++) cmp = a[j]! - b[j]!;
      if (cmp > 0 || (cmp === 0 && a.length > b.length))
        evidenceFail("bad-token", "signedAttrs not DER-sorted");
    }
    let sawContentType = false;
    let sawMessageDigest = false;
    for (const attr of attrs) {
      const parts = nodeChildren(expectTag(attr, 0x30, "attribute"), "attribute");
      if (parts.length !== 2) evidenceFail("bad-token", "malformed signed attribute");
      const attrOid = oidString(parts[0]!);
      const values = nodeChildren(
        expectTag(parts[1]!, 0x31, "attribute values"),
        "attribute values",
      );
      if (values.length !== 1) evidenceFail("bad-token", "signed attribute must have one value");
      if (attrOid === OID.contentType) {
        sawContentType = oidString(values[0]!) === OID.tstInfo;
      } else if (attrOid === OID.messageDigest) {
        const expected = digest(cmsDigest!, tstInfoDer);
        sawMessageDigest = bytesEqual(
          content(expectTag(values[0]!, 0x04, "messageDigest")),
          expected,
        );
      } else if (attrOid === OID.signingTime) {
        const signingTime = parseCertTime(values[0]!, "signingTime");
        if (Math.abs(signingTime.getTime() - genTime.getTime()) > 24 * 3600 * 1000) {
          evidenceFail("bad-time", "signingTime disagrees with genTime");
        }
      }
      // Other signed attributes (signingCertificateV2 etc.) are covered by
      // the signature itself; unknown ones do not weaken the pinned check.
    }
    if (!sawContentType || !sawMessageDigest) {
      evidenceFail(
        "bad-token",
        "signedAttrs must bind contentType and messageDigest of the TSTInfo",
      );
    }
    signedBytes = raw(signedAttrs).slice();
    signedBytes[0] = 0x31;
  } else {
    signedBytes = tstInfoDer;
  }

  const pinned = certificates.filter((cert) => trusted.has(toHex(sha256(cert.spkiRaw))));
  if (pinned.length !== 1) {
    evidenceFail(
      "untrusted-tsa",
      "token does not embed exactly one certificate with a pinned SPKI",
    );
  }
  const cert = pinned[0]!;
  if (genTime < cert.notBefore || genTime > cert.notAfter) {
    evidenceFail("bad-cert", "genTime is outside the TSA certificate validity window");
  }
  // Bind SignerInfo sid to the pinned certificate.
  if (signerVersion === 1n) {
    const sid = nodeChildren(
      expectTag(signer[1]!, 0x30, "issuerAndSerialNumber"),
      "issuerAndSerialNumber",
    );
    if (sid.length !== 2) evidenceFail("bad-token", "malformed issuerAndSerialNumber");
    if (
      !bytesEqual(raw(sid[0]!), cert.issuerRaw) ||
      integerValue(sid[1]!, "sid serial") !== cert.serial
    ) {
      evidenceFail("bad-token", "SignerInfo sid does not name the pinned certificate");
    }
  } else if (signerVersion !== 3n) {
    evidenceFail("bad-token", "unsupported SignerInfo version");
  }
  // version 3 (subjectKeyIdentifier): the pinned-SPKI + signature check is
  // the binding; an SKI alone never establishes trust here.

  const ok = await verifyCmsSignature({
    signatureAlgorithmOid: sigAlg.oid,
    signatureAlgorithmParameters: sigAlg.parameters,
    digestAlgorithm: cmsDigest!,
    signedBytes,
    signature,
    cert,
  });
  if (!ok) evidenceFail("bad-signature", "TSA CMS signature does not verify with the pinned key");

  return {
    genTime,
    serialHex: serial.toString(16),
    policyOid,
    nonce,
    hashAlgorithm: imprintHash!,
    digest: imprintDigest.slice(),
    tsaSpkiSha256: toHex(sha256(cert.spkiRaw)),
    signatureAlgorithmOid: sigAlg.oid,
    tokenDer: tokenDer.slice(),
  };
}

/** Verify a TimeStampResp (status + token). Rejection statuses throw. */
export async function verifyTimeStampResponse(
  responseDer: Uint8Array,
  opts: TimeStampVerifyOptions,
): Promise<VerifiedTimeStamp> {
  const resp = nodeChildren(
    expectTag(parseDer(responseDer, "TimeStampResp"), 0x30, "TimeStampResp"),
    "TimeStampResp",
  );
  if (resp.length < 1 || resp.length > 2) evidenceFail("bad-response", "malformed TimeStampResp");
  const statusInfo = nodeChildren(expectTag(resp[0]!, 0x30, "PKIStatusInfo"), "PKIStatusInfo");
  if (statusInfo.length < 1) evidenceFail("bad-response", "missing PKI status");
  const status = integerValue(statusInfo[0]!, "PKI status");
  if (status !== 0n && status !== 1n) {
    evidenceFail("tsa-rejected", `TSA rejected the request (PKI status ${status})`);
  }
  if (resp.length !== 2) evidenceFail("bad-response", "granted response without a token");
  return verifyTimeStampToken(raw(resp[1]!).slice(), opts);
}

// --- Client ----------------------------------------------------------------------

export interface TimeStampClientOptions extends TimeStampVerifyOptions {
  url: string;
  nonce?: bigint;
  timeoutMs?: number;
  /** Inject the pinned egress guard server-side; defaults to global fetch. */
  fetchImpl?: typeof fetch;
}

const MAX_RESPONSE_BYTES = 256 * 1024;

export async function requestTimeStamp(opts: TimeStampClientOptions): Promise<VerifiedTimeStamp> {
  const url = new URL(opts.url);
  if (url.protocol !== "https:") evidenceFail("bad-url", "TSA URL must be https");
  const nonce = opts.nonce ?? randomNonce();
  const requestDer = buildTimeStampRequest({
    hashAlgorithm: opts.expectedHashAlgorithm,
    digest: opts.expectedDigest,
    nonce,
    policyOid: opts.policyOid,
    certReq: true,
  });
  const fetchImpl = opts.fetchImpl ?? fetch;
  const response = await fetchImpl(url, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(opts.timeoutMs ?? 15_000),
    headers: {
      "content-type": "application/timestamp-query",
      accept: "application/timestamp-reply",
    },
    body: requestDer as BodyInit,
  });
  if (!response.ok) evidenceFail("tsa-http", `TSA answered HTTP ${response.status}`);
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/timestamp-reply")) {
    evidenceFail("tsa-http", `unexpected TSA content-type ${contentType}`);
  }
  const declared = Number(response.headers.get("content-length") ?? "0");
  if (declared > MAX_RESPONSE_BYTES) evidenceFail("too-large", "TSA response exceeds cap");
  const body = new Uint8Array(await response.arrayBuffer());
  if (body.length > MAX_RESPONSE_BYTES) evidenceFail("too-large", "TSA response exceeds cap");
  return verifyTimeStampResponse(body, { ...opts, expectedNonce: nonce });
}

export { concat };
