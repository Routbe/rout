/**
 * Browser side of the first-party memory-hard proof-of-work bot check.
 * A proof is solved in the background as soon as a protected form is shown
 * (on the auth card: at the e-mail field's first focus), then taken (once)
 * at submit. Solving happens in the dedicated same-origin worker at the
 * fixed path /workers/rout-pow.js — no third-party script, iframe or
 * service, and no main-thread fallback: without the worker, the check
 * fails closed and the form shows its retry line. Each proof is
 * single-use and bound to host + action + egress bucket on the server, so
 * the cache is per action class and a new proof is prepared after taking.
 */
import { getAltchaChallenge } from "@/lib/altcha.functions";
import { trustedWorkerUrl } from "@/lib/trusted-types";

export type PowAction = "auth" | "form";

type Challenge = {
  v: 2;
  algorithm: string;
  challenge: string;
  salt: string;
  signature: string;
  tier: 0 | 1 | 2;
  expires: number;
  hard: boolean;
};

const THROTTLE_SALT = "rout:signin-guard:v1";
const POW_WORKER_PATH = "/workers/rout-pow.js";
const cached = new Map<PowAction, { proof: string; expiresAt: number }>();
const pending = new Map<PowAction, Promise<string>>();

/**
 * Identity hash for the sign-in throttle: SHA256 over a public salt and
 * the user-typed e-mail, recomputed identically by the server. It holds
 * no key material and is sent to the server as a throttle bucket, so it
 * deliberately runs on crypto.subtle here instead of in the crypto
 * enclave — a blocked enclave worker must not take magic-link/e-mail-code
 * sign-in down with it. Vault/ledger/key operations stay enclave-only
 * with no fallback. Without crypto.subtle (no secure context) this fails
 * closed: the identity hash is never silently skipped, because that
 * would drop the hard-tier throttle signal.
 */
async function sha256Hex(value: string): Promise<string> {
  if (typeof crypto === "undefined" || !crypto.subtle) {
    throw new Error("altcha_identity_hash_unavailable");
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function solveInWorker(ch: Challenge): Promise<string> {
  return new Promise((resolve, reject) => {
    let worker: Worker;
    try {
      // Exact-match TrustedScriptURL policy (rout-worker): the fixed
      // first-party path is the only URL this constructor may receive.
      worker = new Worker(trustedWorkerUrl(new URL(POW_WORKER_PATH, window.location.href)), {
        type: "module",
        name: "rout-pow",
      });
    } catch (err) {
      reject(err);
      return;
    }
    const timer = setTimeout(() => {
      worker.terminate();
      reject(new Error("pow_worker_timeout"));
    }, 120_000);
    worker.onmessage = (e: MessageEvent<{ nonce?: string; error?: string }>) => {
      clearTimeout(timer);
      worker.terminate();
      if (typeof e.data?.nonce === "string") resolve(e.data.nonce);
      else reject(new Error(e.data?.error ?? "pow_worker_unavailable"));
    };
    worker.onerror = worker.onmessageerror = () => {
      clearTimeout(timer);
      worker.terminate();
      reject(new Error("pow_worker_unavailable"));
    };
    try {
      worker.postMessage({ seedHex: ch.challenge, tier: ch.tier });
    } catch {
      clearTimeout(timer);
      worker.terminate();
      reject(new Error("pow_worker_unavailable"));
    }
  });
}

async function solve(ch: Challenge): Promise<string> {
  const nonce = await solveInWorker(ch);
  return btoa(
    JSON.stringify({
      v: 2,
      algorithm: ch.algorithm,
      challenge: ch.challenge,
      salt: ch.salt,
      signature: ch.signature,
      nonce,
    }),
  );
}

async function fetchAndSolve(action: PowAction, identityHash?: string): Promise<string> {
  const ch = (await getAltchaChallenge({
    data: { ...(identityHash ? { identityHash } : {}), action },
  })) as Challenge;
  const proof = await solve(ch);
  cached.set(action, { proof, expiresAt: ch.expires * 1000 - 30_000 });
  return proof;
}

/** Starts solving a proof for this action in the background (no-op if ready). */
export function prefetchProof(action: PowAction = "form"): Promise<string> {
  const hit = cached.get(action);
  if (hit && hit.expiresAt > Date.now()) return Promise.resolve(hit.proof);
  const inFlight = pending.get(action);
  if (inFlight) return inFlight;
  const promise = fetchAndSolve(action).finally(() => {
    pending.delete(action);
  });
  pending.set(action, promise);
  return promise;
}

/**
 * Returns a single-use proof for the next request. With an e-mail address
 * the server may demand a harder tier (after repeated failed sign-ins);
 * an elevated tier always solves fresh instead of spending the cached
 * tier-0 proof.
 */
export async function takeProof(email?: string, action?: PowAction): Promise<string> {
  const act: PowAction = action ?? (email ? "auth" : "form");
  let proof: string;
  if (email) {
    const identityHash = await sha256Hex(`${THROTTLE_SALT}|${email.trim().toLowerCase()}`);
    const ch = (await getAltchaChallenge({ data: { identityHash, action: act } })) as Challenge;
    if (ch.tier === 0) {
      proof = await prefetchProof(act).catch(() => solve(ch));
    } else {
      proof = await solve(ch);
    }
  } else {
    proof = await prefetchProof(act);
  }
  if (cached.get(act)?.proof === proof) cached.delete(act);
  void prefetchProof(act).catch(() => null);
  return proof;
}

/** Always solves a brand-new challenge (no cache) — one retry after a rejected proof. */
export async function freshProof(email?: string, action?: PowAction): Promise<string> {
  const act: PowAction = action ?? (email ? "auth" : "form");
  cached.delete(act);
  const identityHash = email
    ? await sha256Hex(`${THROTTLE_SALT}|${email.trim().toLowerCase()}`)
    : undefined;
  return fetchAndSolve(act, identityHash);
}

/** True when an auth response was rejected by the bot check. */
export function isAltchaRejection(result: unknown): boolean {
  const code = (result as { error?: { code?: string } } | undefined)?.error?.code;
  return typeof code === "string" && code.toLowerCase() === "altcha_invalid";
}

/** Runs an auth call with a proof; retries once with a freshly solved proof if the bot check rejects it. */
export async function withAltcha<T>(
  email: string | undefined,
  run: (proof: string) => Promise<T>,
): Promise<T> {
  const first = await run(await takeProof(email, "auth"));
  if (!isAltchaRejection(first)) return first;
  return run(await freshProof(email, "auth"));
}
