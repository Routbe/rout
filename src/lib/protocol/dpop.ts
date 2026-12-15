/**
 * DPoP proofs (RFC 9449) with Ed25519 (`alg: EdDSA`, OKP JWK). A proof is a
 * one-time JWS over the request method + URL + time, signed by the caller's
 * identity key, so a captured request cannot be replayed elsewhere or later.
 * The key in the proof header is the caller's did:key: the same key must sign
 * the ledger event the request carries.
 *
 * Verification and creation run in the Rust/WASM crypto engine
 * (crates/rout-crypto-core dpop_verify + primitives, ed25519-dalek
 * verify_strict); replay recording stays with the caller (database
 * unique constraint), exactly as before.
 */
import { cryptoCall, i64Field, readI64, textField } from "@/lib/crypto-core/engine";
import { didFromPublicKey } from "./did-key";
import { toB64u } from "./encoding";

export const DPOP_MAX_AGE_S = 60;
export const DPOP_MAX_FUTURE_S = 5;

export type DpopClaims = { jti: string; htm: string; htu: string; iat: number; ath?: string };
export type DpopOk = { ok: true; did: string; jkt: string; jti: string; iat: number };
export type DpopError =
  | "dpop_missing"
  | "dpop_malformed"
  | "dpop_signature_invalid"
  | "dpop_method_mismatch"
  | "dpop_url_mismatch"
  | "dpop_stale"
  | "dpop_ath_mismatch";

/** Scheme + host + path, no query or fragment (RFC 9449 §4.3). */
export function normalizeHtu(u: string): string | null {
  if (typeof u !== "string") return null;
  const r = cryptoCall(26, [u]);
  return r.code === 0 ? textField(r.fields[0]!) : null;
}

export const jwkThumbprint = (x: string): string => textField(cryptoCall(27, [x]).fields[0]!);
export const accessTokenHash = (token: string): string =>
  textField(cryptoCall(28, [token]).fields[0]!);

export type DpopExpect = {
  method: string;
  /** Every URL the request may legitimately have been addressed to (proxied origin + public origin). */
  urls: string[];
  nowS?: number;
  accessToken?: string;
};

const ERROR_BY_CODE: Record<number, DpopError> = {
  [-11]: "dpop_malformed",
  [-12]: "dpop_signature_invalid",
  [-13]: "dpop_method_mismatch",
  [-14]: "dpop_url_mismatch",
  [-15]: "dpop_stale",
  [-16]: "dpop_ath_mismatch",
  [-17]: "dpop_malformed",
};

export function verifyDpop(
  proof: string | null | undefined,
  expect: DpopExpect,
): DpopOk | { ok: false; error: DpopError } {
  if (!proof) return { ok: false, error: "dpop_missing" };
  const now = expect.nowS ?? Math.floor(Date.now() / 1000);
  const tokenField =
    expect.accessToken !== undefined
      ? new Uint8Array([1, ...new TextEncoder().encode(expect.accessToken)])
      : new Uint8Array([0]);
  const r = cryptoCall(1, [
    proof,
    expect.method,
    expect.urls.join("\n"),
    i64Field(now),
    tokenField,
  ]);
  if (r.code !== 0) return { ok: false, error: ERROR_BY_CODE[r.code] ?? "dpop_malformed" };
  return {
    ok: true,
    did: didFromPublicKey(r.fields[0]!),
    jkt: textField(r.fields[1]!),
    jti: textField(r.fields[2]!),
    iat: readI64(r.fields[3]!),
  };
}

/** Creates a proof (enclave worker, agents, tests). Throws on an unusable URL/method/jti. */
export function createDpopProof(
  secretKey: Uint8Array,
  method: string,
  url: string,
  opts: { nowS?: number; accessToken?: string; jti?: string } = {},
): string {
  const jti = opts.jti ?? toB64u(crypto.getRandomValues(new Uint8Array(18)));
  const tokenField =
    opts.accessToken !== undefined
      ? new Uint8Array([1, ...new TextEncoder().encode(opts.accessToken)])
      : new Uint8Array([0]);
  const r = cryptoCall(2, [
    secretKey,
    method,
    url,
    i64Field(opts.nowS ?? Math.floor(Date.now() / 1000)),
    tokenField,
    jti,
  ]);
  if (r.code !== 0) throw new Error("dpop_create_failed");
  return textField(r.fields[0]!);
}
