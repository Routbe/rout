/**
 * ZK-database service: per-user DEK envelope + blind indexes +
 * crypto-shredding orchestration (CEILING-4, db/0333).
 *
 * Lifecycle:
 *   provision  create per-user Transit key, generate DEK, store only the
 *              wrapped DEK. Idempotent; refuses once shredding/shredded.
 *   seal/open  unwrap DEK (one Transit call), seal/open field locally,
 *              wipe DEK. No DEK caching: a cached DEK would survive the
 *              shred that is supposed to kill it.
 *   index      blind-index write/lookup without plaintext PII at rest.
 *   shred      two-phase, retryable: DB begin (blocks new seals) ->
 *              destroy Transit key (the actual crypto-shredding, covers
 *              backups/WAL) -> DB complete (wipe wrapped DEK + rows).
 *              A crash anywhere leaves a state the next run can finish;
 *              it never leaves a state that looks shredded but is not.
 *
 * Every path fails closed with ZkUnavailableError when OpenBao is down
 * or the layer is unconfigured. Legacy plaintext columns are untouched
 * by this layer; migrating a column onto it is a per-column follow-up.
 */
import { BLIND_INDEX_VERSION, blindIndex } from "./blind-index";
import {
  ZkUnavailableError,
  userTransitKeyName,
  type UserKeyTransitPort,
  type ZkDbPort,
} from "./port";
import { openField, sealField } from "./seal";

export class ZkDbService {
  readonly #db: ZkDbPort;
  readonly #transit: UserKeyTransitPort;

  constructor(db: ZkDbPort, transit: UserKeyTransitPort) {
    this.#db = db;
    this.#transit = transit;
  }

  async provision(userId: string): Promise<"registered" | "exists"> {
    const existing = await this.#db.getKey(userId);
    if (existing) {
      if (existing.status !== "active") throw new ZkUnavailableError();
      return "exists";
    }
    await this.#transit.provisionUserKey(userId);
    const dek = crypto.getRandomValues(new Uint8Array(32));
    try {
      const wrapped = await this.#transit.wrapDek(userId, dek);
      return await this.#db.registerKey(
        userId,
        userTransitKeyName(userId),
        wrapped.ciphertext,
        wrapped.keyVersion,
      );
    } finally {
      dek.fill(0);
    }
  }

  async #withDek<T>(userId: string, fn: (dek: Uint8Array) => Promise<T>): Promise<T> {
    const row = await this.#db.getKey(userId);
    if (!row || row.status !== "active" || !row.wrappedDek) throw new ZkUnavailableError();
    const dek = await this.#transit.unwrapDek(userId, row.wrappedDek);
    try {
      if (dek.length !== 32) throw new ZkUnavailableError();
      return await fn(dek);
    } finally {
      dek.fill(0);
    }
  }

  async seal(userId: string, field: string, plaintext: string): Promise<void> {
    const sealed = await this.#withDek(userId, (dek) => sealField(dek, userId, field, plaintext));
    if (!(await this.#db.putSealed(userId, field, sealed))) throw new ZkUnavailableError();
  }

  async open(userId: string, field: string): Promise<string | null> {
    const sealed = await this.#db.getSealed(userId, field);
    if (sealed === null) return null;
    return this.#withDek(userId, (dek) => openField(dek, userId, field, sealed));
  }

  async indexField(userId: string, field: string, value: string): Promise<void> {
    const index = await blindIndex(this.#transit, field, value);
    try {
      if (!(await this.#db.putBlindIndex(userId, field, index, BLIND_INDEX_VERSION))) {
        throw new ZkUnavailableError();
      }
    } finally {
      index.fill(0);
    }
  }

  /** Lookup by plaintext value; returns user id or null. No PII at rest. */
  async lookup(field: string, value: string): Promise<string | null> {
    const index = await blindIndex(this.#transit, field, value);
    try {
      return await this.#db.lookupBlindIndex(field, index, BLIND_INDEX_VERSION);
    } finally {
      index.fill(0);
    }
  }

  /**
   * Crypto-shred one user. Safe to retry after any failure; returns the
   * final status. `already-shredded` and `no-key` are success outcomes
   * for account deletion (nothing left that can open).
   */
  async shred(userId: string): Promise<"shredded" | "already-shredded" | "no-key"> {
    const begun = await this.#db.shredBegin(userId);
    if (!begun) {
      // No key row: still destroy any orphan Transit key from a crashed
      // provision, so deletion never leaves live key material behind.
      await this.#transit.destroyUserKey(userId);
      return "no-key";
    }
    if (begun.status === "shredded") return "already-shredded";
    if (begun.transitKeyName !== userTransitKeyName(userId)) throw new ZkUnavailableError();
    // The irreversible step. If OpenBao is down this throws and the row
    // stays `shredding`: seals are blocked, deletion retries later, and
    // nobody is told the data is gone while it is not.
    await this.#transit.destroyUserKey(userId);
    if (!(await this.#db.shredComplete(userId))) {
      const row = await this.#db.getKey(userId);
      if (row?.status === "shredded") return "already-shredded";
      throw new ZkUnavailableError();
    }
    return "shredded";
  }
}
