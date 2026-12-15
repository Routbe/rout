/**
 * TEST ONLY TSA fixture: mints RFC 3161 tokens with fixed test keys so the
 * evidence tests verify real DER/CMS structures. Never import from product
 * code; these keys are public and worthless.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  OID,
  bool,
  concat,
  ctx,
  generalizedTime,
  int,
  nul,
  oid,
  octets,
  seq,
  set,
  tlv,
} from "@/lib/sign/pades/der";
import { HASH_OIDS, digest, toHex, type HashAlgorithm } from "@/lib/evidence/rfc3161";

const enc = new TextEncoder();
export const TEST_POLICY_OID = "1.2.3.4.5.6";

function name(cn: string): Uint8Array {
  return seq(set(seq(oid(OID.commonName), tlv(0x0c, enc.encode(cn)))));
}
function utcTime(date: Date): Uint8Array {
  const p = (n: number) => String(n).padStart(2, "0");
  const text = `${p(date.getUTCFullYear() % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x17, enc.encode(text));
}
function bitString(bytes: Uint8Array): Uint8Array {
  return tlv(0x03, concat([new Uint8Array([0]), bytes]));
}
function algId(oidValue: string, params?: Uint8Array): Uint8Array {
  return params ? seq(oid(oidValue), params) : seq(oid(oidValue));
}

export interface TestTsa {
  kind: "ed25519" | "ml-dsa-65";
  spkiSha256: string;
  mint(args: {
    hashAlgorithm: HashAlgorithm;
    digest: Uint8Array;
    nonce?: bigint;
    genTime?: Date;
    policyOid?: string;
    serial?: bigint;
  }): Uint8Array; // token ContentInfo DER
  respond(args: Parameters<TestTsa["mint"]>[0]): Uint8Array; // TimeStampResp DER
}

export function makeTestTsa(kind: "ed25519" | "ml-dsa-65", seedByte: number): TestTsa {
  const seed = new Uint8Array(32).fill(seedByte);
  const pq = kind === "ml-dsa-65" ? ml_dsa65.keygen(seed) : null;
  const publicKey = kind === "ed25519" ? ed25519.getPublicKey(seed) : pq!.publicKey;
  const sigAlgOid = kind === "ed25519" ? OID.ed25519 : OID.mlDsa65;
  const spki = seq(algId(sigAlgOid), bitString(publicKey));
  const issuer = name("ROUT Test TSA");
  const serial = 0x1234n;
  const tbs = seq(
    ctx(0, int(2)),
    int(serial),
    algId(sigAlgOid),
    issuer,
    seq(utcTime(new Date("2020-01-01T00:00:00Z")), utcTime(new Date("2040-01-01T00:00:00Z"))),
    name("ROUT Test TSA"),
    spki,
  );
  const sign = (message: Uint8Array) =>
    kind === "ed25519" ? ed25519.sign(message, seed) : ml_dsa65.sign(message, pq!.secretKey);
  const cert = seq(tbs, algId(sigAlgOid), bitString(sign(tbs)));

  const mint: TestTsa["mint"] = (args) => {
    const genTime = args.genTime ?? new Date();
    const tstParts: Uint8Array[] = [
      int(1),
      oid(args.policyOid ?? TEST_POLICY_OID),
      seq(algId(HASH_OIDS[args.hashAlgorithm], nul()), octets(args.digest)),
      int(args.serial ?? 42n),
      generalizedTime(genTime),
    ];
    if (args.nonce !== undefined) {
      tstParts.push(bool(false)); // ordering
      tstParts.push(int(args.nonce));
    }
    const tstInfo = seq(...tstParts);
    const signedAttrsContent = concat([
      seq(oid(OID.contentType), set(oid(OID.tstInfo))),
      seq(oid(OID.messageDigest), set(octets(digest(args.hashAlgorithm, tstInfo)))),
    ]);
    // DER SET OF sorting is by full encoding; contentType attr sorts before
    // messageDigest attr for these OIDs (verified by the verifier in tests).
    const signedAttrsSet = tlv(0x31, signedAttrsContent);
    const signerInfo = seq(
      int(1),
      seq(issuer, int(serial)),
      algId(HASH_OIDS[args.hashAlgorithm], nul()),
      tlv(0xa0, signedAttrsContent),
      algId(sigAlgOid),
      octets(sign(signedAttrsSet)),
    );
    const signedData = seq(
      int(1),
      set(algId(HASH_OIDS[args.hashAlgorithm], nul())),
      seq(oid(OID.tstInfo), ctx(0, octets(tstInfo))),
      tlv(0xa0, cert),
      set(signerInfo),
    );
    return seq(oid(OID.signedData), ctx(0, signedData));
  };

  return {
    kind,
    spkiSha256: toHex(sha256(spki)),
    mint,
    respond: (args) => seq(seq(int(0)), mint(args)),
  };
}

/** TEST ONLY signer certificate (Ed25519 or ML-DSA-65) for PAdES tests. */
export function makeTestSignerCert(kind: "ed25519" | "ml-dsa-65", seedByte: number) {
  const seed = new Uint8Array(32).fill(seedByte);
  const pq = kind === "ml-dsa-65" ? ml_dsa65.keygen(seed) : null;
  const publicKey = kind === "ed25519" ? ed25519.getPublicKey(seed) : pq!.publicKey;
  const sigAlgOid = kind === "ed25519" ? OID.ed25519 : OID.mlDsa65;
  const spki = seq(algId(sigAlgOid), bitString(publicKey));
  const issuer = name("ROUT Test Signer CA");
  const tbs = seq(
    ctx(0, int(2)),
    int(kind === "ed25519" ? 0x2001n : 0x2002n),
    algId(sigAlgOid),
    issuer,
    seq(utcTime(new Date("2020-01-01T00:00:00Z")), utcTime(new Date("2040-01-01T00:00:00Z"))),
    name(kind === "ed25519" ? "ROUT Test Signer Ed25519" : "ROUT Test Signer ML-DSA-65"),
    spki,
  );
  const signature =
    kind === "ed25519" ? ed25519.sign(tbs, seed) : ml_dsa65.sign(tbs, pq!.secretKey);
  return {
    seed,
    certDer: seq(tbs, algId(sigAlgOid), bitString(signature)),
    spkiSha256: toHex(sha256(spki)),
  };
}
