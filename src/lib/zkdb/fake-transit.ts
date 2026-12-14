/**
 * In-memory OpenBao Transit double for tests (CEILING-4).
 *
 * It is a faithful double where it matters: each per-user key is random
 * material held only here (outside the "database"), wraps are AES-256-GCM
 * under a context-derived key in `vault:v1:...` form, and destroying a
 * user key drops the material so every previously wrapped DEK — including
 * copies restored from a simulated backup — stops opening. That is the
 * crypto-shredding proof; a mock that only flips a flag would prove
 * nothing.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  TRANSIT_CIPHERTEXT_RE,
  ZkUnavailableError,
  userTransitKeyName,
  type UserKeyTransitPort,
} from "./port";

const enc = new TextEncoder();

async function derivedKey(master: Uint8Array, userId: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", master as BufferSource, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: enc.encode("rout-zkdb-fake-transit-v1") as BufferSource,
      info: enc.encode(`rout-zkdb-dek-wrap-v1|${userId}`) as BufferSource,
    },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export class FakeUserKeyTransit implements UserKeyTransitPort {
  readonly #keys = new Map<string, Uint8Array>();
  readonly #blindKey = crypto.getRandomValues(new Uint8Array(32));
  /** Test hook: simulate OpenBao being sealed/unreachable. */
  unavailable = false;

  #assertUp(): void {
    if (this.unavailable) throw new ZkUnavailableError();
  }

  async provisionUserKey(userId: string): Promise<void> {
    this.#assertUp();
    const name = userTransitKeyName(userId);
    if (!this.#keys.has(name)) {
      this.#keys.set(name, crypto.getRandomValues(new Uint8Array(32)));
    }
  }

  async wrapDek(userId: string, dek: Uint8Array): Promise<{ ciphertext: string; keyVersion: number }> {
    this.#assertUp();
    const master = this.#keys.get(userTransitKeyName(userId));
    if (!master || dek.length !== 32) throw new ZkUnavailableError();
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce as BufferSource },
        await derivedKey(master, userId),
        dek as BufferSource,
      ),
    );
    const body = new Uint8Array(nonce.length + ct.length);
    body.set(nonce);
    body.set(ct, nonce.length);
    let s = "";
    for (const b of body) s += String.fromCharCode(b);
    return { ciphertext: `vault:v1:${btoa(s)}`, keyVersion: 1 };
  }

  async unwrapDek(userId: string, wrappedDek: string): Promise<Uint8Array> {
    this.#assertUp();
    const master = this.#keys.get(userTransitKeyName(userId));
    if (!master || !TRANSIT_CIPHERTEXT_RE.test(wrappedDek)) throw new ZkUnavailableError();
    let body: Uint8Array;
    try {
      body = Uint8Array.from(atob(wrappedDek.split(":")[2]!), (c) => c.charCodeAt(0));
    } catch {
      throw new ZkUnavailableError();
    }
    try {
      const pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: body.slice(0, 12) as BufferSource },
        await derivedKey(master, userId),
        body.slice(12) as BufferSource,
      );
      return new Uint8Array(pt);
    } catch {
      throw new ZkUnavailableError();
    }
  }

  async destroyUserKey(userId: string): Promise<void> {
    this.#assertUp();
    const name = userTransitKeyName(userId);
    const master = this.#keys.get(name);
    if (master) {
      master.fill(0);
      this.#keys.delete(name);
    }
    // Verify gone, mirroring the production adapter's read-back check.
    if (this.#keys.has(name)) throw new ZkUnavailableError();
  }

  async blindIndexHmac(input: Uint8Array): Promise<Uint8Array> {
    this.#assertUp();
    return hmac(sha256, this.#blindKey, input);
  }

  /** Test introspection only: does key material still exist? */
  hasUserKey(userId: string): boolean {
    return this.#keys.has(userTransitKeyName(userId));
  }
}
