/**
 * Hybrid PAdES-LTA profile (ETSI EN 319 142-1 shape, ROUT strictness):
 * one detached CMS SignedData carrying exactly two SignerInfos —
 * Ed25519 and ML-DSA-65 — over the same PDF ByteRange digest, each with a
 * signature-time-stamp unsigned attribute (B-T), plus a separate document
 * timestamp token over the whole file (B-LTA archive stamp).
 *
 * Both signatures are required; a CMS with only the classical signer (the
 * legacy form) is rejected by this verifier, never downgraded. Signer
 * certificates are pinned by SPKI SHA-256 fingerprint, exactly like the
 * RFC 3161 verifier.
 *
 * Honest scope: this is the cryptographic profile engine only. It does not
 * make ROUT Sign a PAdES/qualified signature service — that still requires
 * a QTSP adapter, DSS validation data (cert chains, CRL/OCSP) and PDF
 * incremental-update plumbing, none of which is claimed or wired here
 * (see src/lib/sign/AGENTS.md).
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  OID,
  concat,
  content,
  ctx,
  generalizedTime,
  int,
  oid,
  oidString,
  octets,
  raw,
  seq,
  set,
  tlv,
  type Node,
} from "./der";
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
  parseCertTime,
  parseCertificate,
  parseDer,
  toHex,
  verifyCmsSignature,
  verifyTimeStampToken,
  type HashAlgorithm,
  type ParsedCertificate,
  type VerifiedTimeStamp,
} from "@/lib/evidence/rfc3161";

export interface HybridPadesSigner {
  algorithm: "Ed25519" | "ML-DSA-65";
  spkiSha256: string;
  signingTime: Date;
  signatureTimestamp: VerifiedTimeStamp;
}

export interface VerifiedHybridPades {
  hashAlgorithm: HashAlgorithm;
  byteRangeDigest: Uint8Array;
  signers: HybridPadesSigner[];
}

function sortDer(items: readonly Uint8Array[]): Uint8Array[] {
  return [...items].sort((a, b) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
    return a.length - b.length;
  });
}

function signedAttributes(args: {
  hashAlgorithm: HashAlgorithm;
  byteRangeDigest: Uint8Array;
  signingTime: Date;
}): Uint8Array[] {
  return sortDer([
    seq(oid(OID.contentType), set(oid(OID.data))),
    seq(oid(OID.messageDigest), set(octets(args.byteRangeDigest))),
    // signingTime as UTCTime is CMS convention; GeneralizedTime is accepted
    // by our verifier and unambiguous past 2049.
    seq(oid(OID.signingTime), set(generalizedTime(args.signingTime))),
  ]);
}

export interface HybridPadesSigningKey {
  /** DER certificate carrying the Ed25519 SPKI. */
  ed25519CertificateDer: Uint8Array;
  ed25519Seed: Uint8Array;
  /** DER certificate carrying the ML-DSA-65 SPKI. */
  mldsa65CertificateDer: Uint8Array;
  mldsa65Seed: Uint8Array;
}

/**
 * Build the hybrid CMS. `signatureTimestamps` supplies one RFC 3161 token
 * per signer over H(signature value); both are required for the LTA
 * profile, so there is no builder path that emits an unstamped signer.
 */
export async function buildHybridPadesCms(args: {
  hashAlgorithm: HashAlgorithm;
  byteRangeDigest: Uint8Array;
  signingTime: Date;
  key: HybridPadesSigningKey;
  signatureTimestamps: (
    signer: "Ed25519" | "ML-DSA-65",
    signatureDigest: Uint8Array,
  ) => Promise<Uint8Array>;
}): Promise<Uint8Array> {
  if (args.byteRangeDigest.length !== HASH_LENGTHS[args.hashAlgorithm]) {
    evidenceFail("bad-imprint", "ByteRange digest length mismatch");
  }
  const attrs = signedAttributes(args);
  const attrsSetDer = tlv(0x31, concat(attrs));
  const certs = [args.key.ed25519CertificateDer, args.key.mldsa65CertificateDer].map((der) =>
    parseCertificate(parseDer(der, "signer certificate")),
  );
  const pq = ml_dsa65.keygen(args.key.mldsa65Seed);
  try {
    const legs = [
      {
        algorithm: "Ed25519" as const,
        cert: certs[0]!,
        sigAlgOid: OID.ed25519,
        signature: ed25519.sign(attrsSetDer, args.key.ed25519Seed),
      },
      {
        algorithm: "ML-DSA-65" as const,
        cert: certs[1]!,
        sigAlgOid: OID.mlDsa65,
        signature: ml_dsa65.sign(attrsSetDer, pq.secretKey),
      },
    ];
    const signerInfos: Uint8Array[] = [];
    for (const leg of legs) {
      const token = await args.signatureTimestamps(
        leg.algorithm,
        digest(args.hashAlgorithm, leg.signature),
      );
      signerInfos.push(
        seq(
          int(1),
          seq(leg.cert.issuerRaw, int(leg.cert.serial)),
          algorithmIdentifier(HASH_OIDS[args.hashAlgorithm]),
          tlv(0xa0, concat(attrs)),
          algorithmIdentifier(leg.sigAlgOid),
          octets(leg.signature),
          tlv(0xa1, seq(oid(OID.signatureTimeStampToken), set(token))),
        ),
      );
    }
    const signedData = seq(
      int(1),
      set(algorithmIdentifier(HASH_OIDS[args.hashAlgorithm])),
      seq(oid(OID.data)),
      tlv(0xa0, concat([args.key.ed25519CertificateDer, args.key.mldsa65CertificateDer])),
      set(...signerInfos),
    );
    return seq(oid(OID.signedData), ctx(0, signedData));
  } finally {
    pq.secretKey.fill(0);
  }
}

/** Verify the hybrid CMS against the PDF ByteRange digest. Throws on any gap. */
export async function verifyHybridPadesCms(
  cmsDer: Uint8Array,
  args: {
    hashAlgorithm: HashAlgorithm;
    byteRangeDigest: Uint8Array;
    /** Pinned signer SPKI fingerprints; must cover one Ed25519 + one ML-DSA-65. */
    trustedSignerSpkiSha256: readonly string[];
    /** Pinned TSA SPKI fingerprints for signature timestamps. */
    trustedTsaSpkiSha256: readonly string[];
    now?: Date;
  },
): Promise<VerifiedHybridPades> {
  if (args.byteRangeDigest.length !== HASH_LENGTHS[args.hashAlgorithm]) {
    evidenceFail("bad-imprint", "ByteRange digest length mismatch");
  }
  const trustedSigners = new Set(args.trustedSignerSpkiSha256.map((h) => h.toLowerCase()));
  const contentInfo = nodeChildren(
    expectTag(parseDer(cmsDer, "PAdES CMS"), 0x30, "ContentInfo"),
    "ContentInfo",
  );
  if (contentInfo.length !== 2 || oidString(contentInfo[0]!) !== OID.signedData) {
    evidenceFail("bad-cms", "not CMS SignedData");
  }
  const wrapper = nodeChildren(
    expectTag(contentInfo[1]!, 0xa0, "SignedData [0]"),
    "SignedData [0]",
  );
  if (wrapper.length !== 1) evidenceFail("bad-cms", "malformed SignedData wrapper");
  const signedData = nodeChildren(expectTag(wrapper[0]!, 0x30, "SignedData"), "SignedData");
  if (signedData.length < 4) evidenceFail("bad-cms", "SignedData too short");
  const encap = nodeChildren(
    expectTag(signedData[2]!, 0x30, "encapContentInfo"),
    "encapContentInfo",
  );
  if (encap.length !== 1 || oidString(encap[0]!) !== OID.data) {
    evidenceFail("bad-cms", "PAdES CMS must be detached (eContentType data, no eContent)");
  }
  let certificates: ParsedCertificate[] = [];
  let signerInfoNodes: Node[] = [];
  for (const field of signedData.slice(3)) {
    if (field.tag === 0xa0)
      certificates = nodeChildren(field, "certificates").map(parseCertificate);
    else if (field.tag === 0x31) signerInfoNodes = nodeChildren(field, "signerInfos");
    else evidenceFail("bad-cms", `unexpected SignedData tag 0x${field.tag.toString(16)}`);
  }
  if (signerInfoNodes.length !== 2) {
    evidenceFail(
      "downgrade",
      "hybrid PAdES requires exactly two SignerInfos (Ed25519 + ML-DSA-65)",
    );
  }
  const pinnedCerts = certificates.filter((cert) =>
    trustedSigners.has(toHex(sha256(cert.spkiRaw))),
  );
  if (pinnedCerts.length !== 2 || certificates.length !== 2) {
    evidenceFail("untrusted-signer", "CMS must embed exactly the two pinned signer certificates");
  }

  const signers: HybridPadesSigner[] = [];
  for (const signerNode of signerInfoNodes) {
    const signer = nodeChildren(expectTag(signerNode, 0x30, "SignerInfo"), "SignerInfo");
    if (signer.length < 6) evidenceFail("bad-cms", "SignerInfo too short");
    if (integerValue(signer[0]!, "SignerInfo version") !== 1n) {
      evidenceFail("bad-cms", "SignerInfo version must be 1 (issuerAndSerialNumber)");
    }
    const sid = nodeChildren(
      expectTag(signer[1]!, 0x30, "issuerAndSerialNumber"),
      "issuerAndSerialNumber",
    );
    const cert = pinnedCerts.find(
      (c) =>
        bytesEqual(raw(sid[0]!), c.issuerRaw) && integerValue(sid[1]!, "sid serial") === c.serial,
    );
    if (!cert) evidenceFail("untrusted-signer", "SignerInfo does not name a pinned certificate");
    const digestAlg = hashAlgorithmFromOid(algorithmOid(signer[2]!, "digestAlgorithm").oid);
    if (digestAlg !== args.hashAlgorithm)
      evidenceFail("bad-cms", "SignerInfo digest algorithm mismatch");

    let index = 3;
    if (signer[index]?.tag !== 0xa0)
      evidenceFail("bad-cms", "signedAttrs are required in the hybrid profile");
    const signedAttrs = signer[index]!;
    index += 1;
    const sigAlg = algorithmOid(signer[index]!, "signatureAlgorithm");
    index += 1;
    const signature = content(expectTag(signer[index]!, 0x04, "signature")).slice();
    index += 1;

    const algorithm =
      sigAlg.oid === OID.ed25519 ? "Ed25519" : sigAlg.oid === OID.mlDsa65 ? "ML-DSA-65" : null;
    if (!algorithm)
      evidenceFail("downgrade", `unsupported PAdES signature algorithm ${sigAlg.oid}`);
    if (signers.some((s) => s.algorithm === algorithm)) {
      evidenceFail("downgrade", `duplicate ${algorithm} SignerInfo`);
    }

    let sawContentType = false;
    let sawMessageDigest = false;
    let signingTime: Date | null = null;
    const attrNodes = nodeChildren(signedAttrs, "signedAttrs");
    const attrRaws = attrNodes.map((a) => raw(a));
    if (!bytesEqual(concat(sortDer(attrRaws)), concat(attrRaws))) {
      evidenceFail("bad-cms", "signedAttrs not DER-sorted");
    }
    for (const attr of attrNodes) {
      const parts = nodeChildren(expectTag(attr, 0x30, "attribute"), "attribute");
      const attrOid = oidString(parts[0]!);
      const values = nodeChildren(
        expectTag(parts[1]!, 0x31, "attribute values"),
        "attribute values",
      );
      if (values.length !== 1) evidenceFail("bad-cms", "signed attribute must have one value");
      if (attrOid === OID.contentType) sawContentType = oidString(values[0]!) === OID.data;
      else if (attrOid === OID.messageDigest) {
        sawMessageDigest = bytesEqual(
          content(expectTag(values[0]!, 0x04, "messageDigest")),
          args.byteRangeDigest,
        );
      } else if (attrOid === OID.signingTime)
        signingTime = parseCertTime(values[0]!, "signingTime");
    }
    if (!sawContentType || !sawMessageDigest || !signingTime) {
      evidenceFail(
        "bad-cms",
        "signedAttrs must bind contentType, ByteRange messageDigest and signingTime",
      );
    }
    if (signingTime! < cert!.notBefore || signingTime! > cert!.notAfter) {
      evidenceFail("bad-cert", "signingTime outside signer certificate validity");
    }
    const signedBytes = raw(signedAttrs).slice();
    signedBytes[0] = 0x31;
    const ok = await verifyCmsSignature({
      signatureAlgorithmOid: sigAlg.oid,
      signatureAlgorithmParameters: sigAlg.parameters,
      digestAlgorithm: args.hashAlgorithm,
      signedBytes,
      signature,
      cert: cert!,
    });
    if (!ok) evidenceFail("bad-signature", `${algorithm} PAdES signature does not verify`);

    // Unsigned attributes: exactly one signature-time-stamp token (B-T).
    let signatureTimestamp: VerifiedTimeStamp | null = null;
    for (const field of signer.slice(index)) {
      if (field.tag !== 0xa1) evidenceFail("bad-cms", "unexpected SignerInfo field");
      for (const attr of nodeChildren(field, "unsignedAttrs")) {
        const parts = nodeChildren(
          expectTag(attr, 0x30, "unsigned attribute"),
          "unsigned attribute",
        );
        if (oidString(parts[0]!) !== OID.signatureTimeStampToken) {
          evidenceFail(
            "bad-cms",
            "only signature-time-stamp unsigned attributes are in the profile",
          );
        }
        const values = nodeChildren(
          expectTag(parts[1]!, 0x31, "attribute values"),
          "attribute values",
        );
        if (values.length !== 1 || signatureTimestamp) {
          evidenceFail("bad-cms", "exactly one signature timestamp per signer");
        }
        signatureTimestamp = await verifyTimeStampToken(raw(values[0]!).slice(), {
          expectedHashAlgorithm: args.hashAlgorithm,
          expectedDigest: digest(args.hashAlgorithm, signature),
          trustedSpkiSha256: args.trustedTsaSpkiSha256,
          now: args.now,
        });
        if (signatureTimestamp.genTime < signingTime!) {
          evidenceFail("bad-time", "signature timestamp predates signingTime");
        }
      }
    }
    if (!signatureTimestamp) {
      evidenceFail("bad-cms", "signature timestamp (PAdES B-T) is required in the LTA profile");
    }
    signers.push({
      algorithm: algorithm!,
      spkiSha256: toHex(sha256(cert!.spkiRaw)),
      signingTime: signingTime!,
      signatureTimestamp: signatureTimestamp!,
    });
  }
  if (
    !signers.some((s) => s.algorithm === "Ed25519") ||
    !signers.some((s) => s.algorithm === "ML-DSA-65")
  ) {
    evidenceFail("downgrade", "both Ed25519 and ML-DSA-65 signers are required");
  }
  return {
    hashAlgorithm: args.hashAlgorithm,
    byteRangeDigest: args.byteRangeDigest.slice(),
    signers,
  };
}

/**
 * PAdES B-LTA document timestamp: an RFC 3161 token whose imprint is the
 * digest of the whole file (ByteRange of the DocTimeStamp dictionary).
 * Renewal = a new document timestamp over the then-current file, verified
 * the same way; the ERS module covers the equivalent archive chain.
 */
export async function verifyPadesDocumentTimestamp(
  tokenDer: Uint8Array,
  args: {
    hashAlgorithm: HashAlgorithm;
    documentDigest: Uint8Array;
    trustedTsaSpkiSha256: readonly string[];
    now?: Date;
  },
): Promise<VerifiedTimeStamp> {
  return verifyTimeStampToken(tokenDer, {
    expectedHashAlgorithm: args.hashAlgorithm,
    expectedDigest: args.documentDigest,
    trustedSpkiSha256: args.trustedTsaSpkiSha256,
    now: args.now,
  });
}
