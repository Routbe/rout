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
 * Build and verification run in the Rust/WASM crypto engine
 * (crates/rout-crypto-core pades_cms over the `cms`/`x509-cert` crates,
 * ed25519-dalek, fips204 ML-DSA-65, p256 for ECDSA TSA signatures).
 * Profile decision: TSA CMS signatures verify for Ed25519, ML-DSA-65
 * and P-256 ECDSA; RSA/P-384/P-521 TSA signatures are refused
 * fail-closed (bad-signature) — the core carries no RSA verifier and a
 * TS fallback would undo the consolidation. Revisit with the QTSP
 * adapter, whose TSA profile decides the real requirement.
 *
 * Honest scope: this is the cryptographic profile engine only. It does not
 * make ROUT Sign a PAdES/qualified signature service — that still requires
 * a QTSP adapter, DSS validation data (cert chains, CRL/OCSP) and PDF
 * incremental-update plumbing, none of which is claimed or wired here
 * (see src/lib/sign/AGENTS.md).
 */
import {
  cryptoCall,
  engineEntropy,
  i64Field,
  readI64,
  textField,
  type EngineResult,
} from "@/lib/crypto-core/engine";
import {
  EvidenceError,
  HASH_LENGTHS,
  evidenceFail,
  type HashAlgorithm,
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

export interface HybridPadesSigningKey {
  /** DER certificate carrying the Ed25519 SPKI. */
  ed25519CertificateDer: Uint8Array;
  ed25519Seed: Uint8Array;
  /** DER certificate carrying the ML-DSA-65 SPKI. */
  mldsa65CertificateDer: Uint8Array;
  mldsa65Seed: Uint8Array;
}

const ALG_CODE: Record<HashAlgorithm, number> = { sha256: 0, sha384: 1, sha512: 2 };
const CODE_ALG: HashAlgorithm[] = ["sha256", "sha384", "sha512"];
const MAX_FUTURE_SKEW_S = 300;

function unwrap(r: EngineResult): Uint8Array[] {
  if (r.code === 0) return r.fields;
  const message = r.message ?? "";
  const sep = message.indexOf(":");
  if (sep > 0) throw new EvidenceError(message.slice(0, sep), message.slice(sep + 1));
  throw new EvidenceError("bad-cms", "crypto engine refused the PAdES operation");
}

function checkDigest(alg: HashAlgorithm, digestBytes: Uint8Array): void {
  if (digestBytes.length !== HASH_LENGTHS[alg]) {
    evidenceFail("bad-imprint", "ByteRange digest length mismatch");
  }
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
  checkDigest(args.hashAlgorithm, args.byteRangeDigest);
  const signingTimeS = Math.floor(args.signingTime.getTime() / 1000);
  const entropy = engineEntropy(32);
  let signed: Uint8Array[];
  try {
    signed = unwrap(
      cryptoCall(21, [
        new Uint8Array([ALG_CODE[args.hashAlgorithm]]),
        args.byteRangeDigest,
        i64Field(signingTimeS),
        args.key.ed25519Seed,
        args.key.mldsa65Seed,
        entropy,
      ]),
    );
  } finally {
    entropy.fill(0);
  }
  const [edDigest, pqDigest, edSig, pqSig] = signed as [
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
  ];
  const edToken = await args.signatureTimestamps("Ed25519", edDigest);
  const pqToken = await args.signatureTimestamps("ML-DSA-65", pqDigest);
  const assembled = unwrap(
    cryptoCall(22, [
      new Uint8Array([ALG_CODE[args.hashAlgorithm]]),
      args.byteRangeDigest,
      i64Field(signingTimeS),
      args.key.ed25519CertificateDer,
      edSig,
      edToken,
      args.key.mldsa65CertificateDer,
      pqSig,
      pqToken,
    ]),
  );
  return assembled[0]!;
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
  checkDigest(args.hashAlgorithm, args.byteRangeDigest);
  const nowS = Math.floor((args.now ?? new Date()).getTime() / 1000);
  const fields = unwrap(
    cryptoCall(23, [
      cmsDer,
      new Uint8Array([ALG_CODE[args.hashAlgorithm]]),
      args.byteRangeDigest,
      args.trustedSignerSpkiSha256.map((h) => h.toLowerCase()).join("\n"),
      args.trustedTsaSpkiSha256.map((h) => h.toLowerCase()).join("\n"),
      i64Field(nowS),
    ]),
  );
  const signers: HybridPadesSigner[] = [];
  for (let i = 0; i + 11 <= fields.length; i += 11) {
    const f = fields.slice(i, i + 11);
    const nonceText = textField(f[6]!);
    signers.push({
      algorithm: textField(f[0]!) as "Ed25519" | "ML-DSA-65",
      spkiSha256: textField(f[1]!),
      signingTime: new Date(readI64(f[2]!) * 1000),
      signatureTimestamp: {
        genTime: new Date(readI64(f[3]!) * 1000),
        serialHex: textField(f[4]!),
        policyOid: textField(f[5]!),
        nonce: nonceText === "" ? null : BigInt(nonceText),
        hashAlgorithm: CODE_ALG[f[10]![0]!]!,
        digest: f[9]!,
        tsaSpkiSha256: textField(f[7]!),
        signatureAlgorithmOid: textField(f[8]!),
        // The engine verifies the embedded token in place; the raw
        // token bytes are not echoed back out of the CMS.
        tokenDer: new Uint8Array(0),
      },
    });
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
  if (args.documentDigest.length !== HASH_LENGTHS[args.hashAlgorithm]) {
    evidenceFail("bad-imprint", "document digest length mismatch");
  }
  const nowS = Math.floor((args.now ?? new Date()).getTime() / 1000);
  const f = unwrap(
    cryptoCall(24, [
      tokenDer,
      new Uint8Array([ALG_CODE[args.hashAlgorithm]]),
      args.documentDigest,
      args.trustedTsaSpkiSha256.map((h) => h.toLowerCase()).join("\n"),
      i64Field(nowS),
      i64Field(MAX_FUTURE_SKEW_S),
      "",
      "",
    ]),
  );
  const nonceText = textField(f[3]!);
  return {
    genTime: new Date(readI64(f[0]!) * 1000),
    serialHex: textField(f[1]!),
    policyOid: textField(f[2]!),
    nonce: nonceText === "" ? null : BigInt(nonceText),
    hashAlgorithm: CODE_ALG[f[4]![0]!]!,
    digest: f[5]!,
    tsaSpkiSha256: textField(f[6]!),
    signatureAlgorithmOid: textField(f[7]!),
    tokenDer: tokenDer.slice(),
  };
}
