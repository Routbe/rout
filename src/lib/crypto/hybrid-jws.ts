/**
 * Hybrid token signatures: Ed25519 + ML-DSA-65, BOTH required (strict AND).
 *
 * Wire form is JWS General JSON Serialization (RFC 7515 §7.2.1) with exactly
 * two signatures over the same payload:
 *   - `alg: "EdDSA"`     (Ed25519, RFC 8037)
 *   - `alg: "ML-DSA-65"` (FIPS 204 via RFC 9964; empty context, as RFC 9964
 *                         requires — noble's default context is empty)
 * Both protected headers carry `crit: ["rout_hybrid"]` and
 * `rout_hybrid: "Ed25519+ML-DSA-65"`, so a verifier that does not understand
 * the hybrid requirement must reject the token instead of accepting one leg
 * (RFC 7515 §4.3). There is deliberately no compact-serialization form: a
 * single-signature compact JWS can never be a hybrid token.
 *
 * Downgrade rules (fail-closed): missing/extra/duplicate signature entries,
 * unknown or mismatched `kid`, unknown `crit` values, unprotected headers,
 * wrong signature lengths, and either signature failing all reject the whole
 * token. The legacy single-Ed25519 path is a separate, explicitly named
 * function (`verifyLegacyEd25519Jws`) so no caller can reach it by omission.
 *
 * This module is not wired into the OAuth/OIDC token endpoints: those keep
 * issuing ES256 (FAPI profile) until a separate activation decision publishes
 * hybrid keys and updates discovery metadata. Keys are caller-supplied; this
 * module holds no key material of its own.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  b64uDecode,
  b64uEncode,
  ML_DSA65_PUBLIC_KEY_BYTES,
  ML_DSA65_SIGNATURE_BYTES,
} from "@/lib/support/hybrid-signature";

export const HYBRID_PROFILE = "Ed25519+ML-DSA-65" as const;
export const HYBRID_ED_ALG = "EdDSA" as const;
export const HYBRID_PQ_ALG = "ML-DSA-65" as const;

const MAX_TOKEN_BYTES = 64 * 1024;
const MAX_PAYLOAD_BYTES = 16 * 1024;
const KID_RE = /^[A-Za-z0-9._~-]{1,128}$/;

export class HybridTokenError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "HybridTokenError";
    this.code = code;
  }
}
function fail(code: string, message: string): never {
  throw new HybridTokenError(code, message);
}

export interface HybridTokenPublicKey {
  kid: string;
  ed25519: Uint8Array;
  mldsa65: Uint8Array;
}
export interface HybridTokenSigningKey {
  kid: string;
  /** 32-byte Ed25519 seed. Caller wipes after use. */
  ed25519Seed: Uint8Array;
  /** 32-byte ML-DSA-65 seed (RFC 9964 private-key form). Caller wipes. */
  mldsa65Seed: Uint8Array;
}

export interface HybridJws {
  payload: string;
  signatures: { protected: string; signature: string }[];
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function strictB64u(text: unknown, what: string): Uint8Array {
  if (typeof text !== "string" || text.length === 0 || !/^[A-Za-z0-9_-]+$/.test(text)) {
    fail("bad-encoding", `${what} is not canonical base64url`);
  }
  let bytes: Uint8Array;
  try {
    bytes = b64uDecode(text);
  } catch {
    fail("bad-encoding", `${what} is not canonical base64url`);
  }
  // Re-encode equality rejects non-canonical trailing bits / padding tricks.
  if (b64uEncode(bytes!) !== text) fail("bad-encoding", `${what} is not canonical base64url`);
  return bytes!;
}

function parseJsonObject(bytes: Uint8Array, what: string): Record<string, unknown> {
  let text: string;
  try {
    text = dec.decode(bytes);
  } catch {
    fail("bad-json", `${what} is not valid UTF-8`);
  }
  let value: unknown;
  try {
    value = JSON.parse(text!);
  } catch {
    fail("bad-json", `${what} is not valid JSON`);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    fail("bad-json", `${what} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function protectedHeader(alg: string, kid: string, typ: string): string {
  return b64uEncode(
    enc.encode(
      JSON.stringify({ alg, kid, typ, crit: ["rout_hybrid"], rout_hybrid: HYBRID_PROFILE }),
    ),
  );
}

function checkKid(kid: unknown): string {
  if (typeof kid !== "string" || !KID_RE.test(kid)) fail("bad-kid", "kid is missing or malformed");
  return kid;
}

/** Sign a claims object as a hybrid JWS. Both seeds must be present. */
export function signHybridJws(
  claims: Record<string, unknown>,
  key: HybridTokenSigningKey,
  opts: { typ?: string } = {},
): HybridJws {
  checkKid(key.kid);
  if (key.ed25519Seed.length !== 32) fail("bad-key", "Ed25519 seed must be 32 bytes");
  if (key.mldsa65Seed.length !== 32) fail("bad-key", "ML-DSA-65 seed must be 32 bytes");
  const payloadBytes = enc.encode(JSON.stringify(claims));
  if (payloadBytes.length > MAX_PAYLOAD_BYTES)
    fail("too-large", "payload exceeds hybrid token cap");
  const payload = b64uEncode(payloadBytes);
  const typ = opts.typ ?? "JWT";
  const edProtected = protectedHeader(HYBRID_ED_ALG, key.kid, typ);
  const pqProtected = protectedHeader(HYBRID_PQ_ALG, key.kid, typ);
  const pq = ml_dsa65.keygen(key.mldsa65Seed);
  try {
    return {
      payload,
      signatures: [
        {
          protected: edProtected,
          signature: b64uEncode(
            ed25519.sign(enc.encode(`${edProtected}.${payload}`), key.ed25519Seed),
          ),
        },
        {
          protected: pqProtected,
          signature: b64uEncode(
            ml_dsa65.sign(enc.encode(`${pqProtected}.${payload}`), pq.secretKey),
          ),
        },
      ],
    };
  } finally {
    pq.secretKey.fill(0);
  }
}

/** Derive the public half of a hybrid signing key (for key publication). */
export function hybridTokenPublicKey(key: HybridTokenSigningKey): HybridTokenPublicKey {
  checkKid(key.kid);
  const pq = ml_dsa65.keygen(key.mldsa65Seed);
  try {
    return {
      kid: key.kid,
      ed25519: ed25519.getPublicKey(key.ed25519Seed),
      mldsa65: pq.publicKey.slice(),
    };
  } finally {
    pq.secretKey.fill(0);
  }
}

export interface HybridVerifyOptions {
  issuer?: string;
  audience?: string;
  typ?: string;
  /** POSIX seconds; defaults to wall clock. */
  nowSeconds?: number;
  clockSkewSeconds?: number;
  /** Require an `exp` claim. Default true. */
  requireExp?: boolean;
}

function checkClaims(claims: Record<string, unknown>, opts: HybridVerifyOptions): void {
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSeconds ?? 60;
  if (!Number.isSafeInteger(now) || skew < 0 || skew > 3600)
    fail("bad-policy", "invalid clock policy");
  if (opts.issuer !== undefined && claims["iss"] !== opts.issuer)
    fail("bad-claims", "issuer mismatch");
  if (opts.audience !== undefined) {
    const aud = claims["aud"];
    const ok = aud === opts.audience || (Array.isArray(aud) && aud.includes(opts.audience));
    if (!ok) fail("bad-claims", "audience mismatch");
  }
  const exp = claims["exp"];
  if (exp === undefined) {
    if (opts.requireExp !== false) fail("bad-claims", "exp is required");
  } else {
    if (typeof exp !== "number" || !Number.isSafeInteger(exp))
      fail("bad-claims", "exp must be an integer");
    if (now > exp + skew) fail("expired", "token is expired");
  }
  for (const name of ["nbf", "iat"] as const) {
    const v = claims[name];
    if (v === undefined) continue;
    if (typeof v !== "number" || !Number.isSafeInteger(v))
      fail("bad-claims", `${name} must be an integer`);
    if (name === "nbf" && now + skew < v) fail("not-yet-valid", "token is not yet valid");
    if (name === "iat" && v > now + skew) fail("bad-claims", "iat is in the future");
  }
}

/**
 * Verify a hybrid JWS. `keys` is the caller's pinned key set (by kid); a
 * token naming any other kid, or carrying only one signature leg, is
 * rejected — never partially trusted.
 */
export function verifyHybridJws(
  input: string | HybridJws,
  keys: readonly HybridTokenPublicKey[],
  opts: HybridVerifyOptions = {},
): { claims: Record<string, unknown>; kid: string } {
  let jws: unknown = input;
  if (typeof input === "string") {
    if (input.length > MAX_TOKEN_BYTES) fail("too-large", "token exceeds hybrid token cap");
    // A compact JWS (a.b.c) is the legacy single-signature form: refuse it
    // here so downgrade cannot happen by presenting the old format.
    if (!input.trimStart().startsWith("{")) {
      fail("downgrade", "compact/single-signature form is not a hybrid token");
    }
    try {
      jws = JSON.parse(input);
    } catch {
      fail("bad-json", "token is not valid JSON");
    }
  }
  if (!jws || typeof jws !== "object" || Array.isArray(jws))
    fail("bad-format", "token must be a JWS object");
  const obj = jws as Record<string, unknown>;
  for (const field of Object.keys(obj)) {
    if (field !== "payload" && field !== "signatures")
      fail("bad-format", `unexpected JWS field ${field}`);
  }
  const payloadBytes = strictB64u(obj["payload"], "payload");
  if (payloadBytes.length > MAX_PAYLOAD_BYTES)
    fail("too-large", "payload exceeds hybrid token cap");
  const payload = obj["payload"] as string;
  const signatures = obj["signatures"];
  if (!Array.isArray(signatures) || signatures.length !== 2) {
    fail("downgrade", "hybrid token must carry exactly two signatures (Ed25519 and ML-DSA-65)");
  }

  const byAlg = new Map<string, { protected: string; signature: Uint8Array; kid: string }>();
  for (const entry of signatures) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry))
      fail("bad-format", "signature entry malformed");
    const e = entry as Record<string, unknown>;
    for (const field of Object.keys(e)) {
      if (field !== "protected" && field !== "signature") {
        // Unprotected headers are a classic downgrade/confusion vector.
        fail("bad-format", `unexpected signature field ${field}`);
      }
    }
    const protectedText = e["protected"];
    const header = parseJsonObject(
      strictB64u(protectedText, "protected header"),
      "protected header",
    );
    const alg = header["alg"];
    if (alg !== HYBRID_ED_ALG && alg !== HYBRID_PQ_ALG)
      fail("downgrade", `unsupported alg ${String(alg)}`);
    if (byAlg.has(alg)) fail("downgrade", `duplicate ${alg} signature entry`);
    const crit = header["crit"];
    if (!Array.isArray(crit) || crit.length !== 1 || crit[0] !== "rout_hybrid") {
      fail("downgrade", 'crit must be exactly ["rout_hybrid"]');
    }
    if (header["rout_hybrid"] !== HYBRID_PROFILE) fail("downgrade", "rout_hybrid profile mismatch");
    for (const field of Object.keys(header)) {
      if (!["alg", "kid", "typ", "crit", "rout_hybrid"].includes(field)) {
        fail("bad-format", `unexpected protected header field ${field}`);
      }
    }
    if (opts.typ !== undefined && header["typ"] !== opts.typ) fail("bad-format", "typ mismatch");
    byAlg.set(alg, {
      protected: protectedText as string,
      signature: strictB64u(e["signature"], "signature"),
      kid: checkKid(header["kid"]),
    });
  }
  const ed = byAlg.get(HYBRID_ED_ALG);
  const pq = byAlg.get(HYBRID_PQ_ALG);
  if (!ed || !pq) fail("downgrade", "both Ed25519 and ML-DSA-65 signatures are required");
  if (ed!.kid !== pq!.kid) fail("bad-kid", "signature legs name different kids");
  const key = keys.find((k) => k.kid === ed!.kid);
  if (!key) fail("unknown-kid", "token kid is not in the pinned key set");
  if (key!.ed25519.length !== 32 || key!.mldsa65.length !== ML_DSA65_PUBLIC_KEY_BYTES) {
    fail("bad-key", "pinned hybrid key has wrong component lengths");
  }
  if (ed!.signature.length !== 64) fail("bad-signature", "Ed25519 signature must be 64 bytes");
  if (pq!.signature.length !== ML_DSA65_SIGNATURE_BYTES) {
    fail("bad-signature", "ML-DSA-65 signature has wrong length");
  }
  let edOk = false;
  let pqOk = false;
  try {
    edOk = ed25519.verify(ed!.signature, enc.encode(`${ed!.protected}.${payload}`), key!.ed25519, {
      zip215: false,
    });
  } catch {
    edOk = false;
  }
  try {
    pqOk = ml_dsa65.verify(pq!.signature, enc.encode(`${pq!.protected}.${payload}`), key!.mldsa65);
  } catch {
    pqOk = false;
  }
  if (!edOk || !pqOk) {
    fail(
      "bad-signature",
      `hybrid verification failed (ed25519=${edOk}, ml-dsa-65=${pqOk}); both are required`,
    );
  }
  const claims = parseJsonObject(payloadBytes, "payload");
  checkClaims(claims, opts);
  return { claims, kid: ed!.kid };
}

/**
 * LEGACY PATH — explicit opt-in only. Verifies a compact single-signature
 * Ed25519 JWS (the pre-hybrid form). Callers must name this function to get
 * classical-only verification; `verifyHybridJws` never falls back to it.
 * Returns `pq: false` so the assurance level is visible in the result type.
 */
export function verifyLegacyEd25519Jws(
  compact: string,
  keys: readonly { kid: string; ed25519: Uint8Array }[],
  opts: HybridVerifyOptions = {},
): { claims: Record<string, unknown>; kid: string; pq: false; legacy: true } {
  if (typeof compact !== "string" || compact.length > MAX_TOKEN_BYTES)
    fail("too-large", "token too large");
  const parts = compact.split(".");
  if (parts.length !== 3) fail("bad-format", "legacy token must be compact JWS");
  const [h, p, s] = parts as [string, string, string];
  const header = parseJsonObject(strictB64u(h, "protected header"), "protected header");
  if (header["alg"] !== HYBRID_ED_ALG) fail("downgrade", "legacy path accepts EdDSA only");
  if ("crit" in header) fail("bad-format", "legacy token must not carry crit extensions");
  const kid = checkKid(header["kid"]);
  const key = keys.find((k) => k.kid === kid);
  if (!key || key.ed25519.length !== 32) fail("unknown-kid", "legacy kid is not pinned");
  const signature = strictB64u(s, "signature");
  let ok = false;
  try {
    ok =
      signature.length === 64 &&
      ed25519.verify(signature, enc.encode(`${h}.${p}`), key!.ed25519, { zip215: false });
  } catch {
    ok = false;
  }
  if (!ok) fail("bad-signature", "legacy Ed25519 signature does not verify");
  const claims = parseJsonObject(strictB64u(p, "payload"), "payload");
  checkClaims(claims, opts);
  return { claims, kid, pq: false, legacy: true };
}

/** JWK publication form: OKP Ed25519 + AKP ML-DSA-65 (RFC 9964), same kid. */
export function hybridJwks(keys: readonly HybridTokenPublicKey[]): {
  keys: Record<string, string>[];
} {
  return {
    keys: keys.flatMap((k): Array<Record<string, string>> => {
      checkKid(k.kid);
      if (k.ed25519.length !== 32 || k.mldsa65.length !== ML_DSA65_PUBLIC_KEY_BYTES) {
        fail("bad-key", "hybrid key has wrong component lengths");
      }
      return [
        {
          kty: "OKP",
          crv: "Ed25519",
          kid: k.kid,
          alg: HYBRID_ED_ALG,
          use: "sig",
          x: b64uEncode(k.ed25519),
        },
        { kty: "AKP", kid: k.kid, alg: HYBRID_PQ_ALG, use: "sig", pub: b64uEncode(k.mldsa65) },
      ];
    }),
  };
}
