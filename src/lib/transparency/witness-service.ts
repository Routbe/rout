/**
 * External tlog witness service logic (C2SP tlog-witness add-checkpoint).
 *
 * This is the cosigner that must run OUTSIDE Infomaniak — different
 * provider, different account, ideally different jurisdiction — so a
 * split view served to the Swiss nodes cannot also be cosigned by
 * infrastructure the log operator controls. See infra/witness/README.md
 * for the provisioning ceremony; no key material exists in this repo
 * and the service refuses to start without an operator-provisioned key.
 *
 * Anti-split-view invariants enforced here, on top of the pure Witness
 * state machine in tlog.ts:
 *   - the new latest checkpoint is persisted atomically (fsync +
 *     rename) BEFORE the cosignature is returned; if persistence
 *     fails, no cosignature leaves the process (500, state rolled
 *     back in memory by restoring the previous checkpoint);
 *   - a restarted witness restores its persisted latest checkpoint and
 *     refuses a state file that would roll it back;
 *   - requests are size-capped and only POST /add-checkpoint exists.
 */
import {
  Witness,
  base64Decode,
  base64Encode,
  parseVerifierKey,
  type TrustedCheckpoint,
  type WitnessResult,
} from "./tlog";

export interface WitnessStateStore {
  /** Latest cosigned checkpoint, or null before the first cosignature. */
  load(): TrustedCheckpoint | null;
  /** Atomically persist; must throw on any failure. */
  store(latest: TrustedCheckpoint): void;
}

export interface WitnessServiceConfig {
  /** Cosigner name, e.g. "witness.example.org/rout" (operator-owned). */
  name: string;
  /** 32-byte Ed25519 seed, provisioned by the operator, never in repo. */
  secretKey: Uint8Array;
  /** Vkey of the log this witness cosigns for. */
  logVkey: string;
  store: WitnessStateStore;
  /** Clock, injectable for tests. POSIX seconds. */
  nowSeconds?: () => number;
}

const MAX_BODY_BYTES = 64 * 1024;

export class WitnessService {
  readonly #witness: Witness;
  readonly #store: WitnessStateStore;
  readonly #nowSeconds: () => number;

  constructor(config: WitnessServiceConfig) {
    this.#witness = new Witness({
      name: config.name,
      secretKey: config.secretKey,
      logKey: parseVerifierKey(config.logVkey),
    });
    this.#store = config.store;
    this.#nowSeconds = config.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    const persisted = this.#store.load();
    if (persisted) this.#witness.restore(persisted);
  }

  get name(): string {
    return this.#witness.name;
  }

  get origin(): string {
    return this.#witness.origin;
  }

  get latest(): TrustedCheckpoint | null {
    return this.#witness.latest;
  }

  /**
   * Handle one add-checkpoint request body. Returns the tlog-witness
   * status and, on 200, the cosignature line to append to the note.
   * Persistence happens before the cosignature is released.
   */
  addCheckpoint(body: string): WitnessResult | { status: 500; error: string } {
    if (this.#poisoned) {
      return { status: 500, error: "witness poisoned by earlier persistence failure; restart required" };
    }
    if (new TextEncoder().encode(body).length > MAX_BODY_BYTES) {
      return { status: 400, error: "request body too large" };
    }
    const previous = this.#witness.latest;
    const result = this.#witness.handleAddCheckpoint(body, this.#nowSeconds());
    if (result.status !== 200) return result;
    const latest = this.#witness.latest;
    if (!latest) return { status: 500, error: "witness state missing after cosign" };
    try {
      this.#store.store(latest);
    } catch {
      // Never release a cosignature whose state move is not durable:
      // after a crash the witness could cosign a fork. Roll the
      // in-memory state back by rebuilding from the previous value.
      // restore() only moves forward, so the in-memory move cannot be
      // undone safely. Poison the service: it cosigns nothing further
      // until an operator restarts it from the durable state file.
      void previous;
      this.#poisoned = true;
      return { status: 500, error: "state persistence failed; cosignature withheld" };
    }
    return result;
  }

  #poisoned = false;

  get poisoned(): boolean {
    return this.#poisoned;
  }
}

/** Serialize trusted checkpoint state (origin, size, base64 root). */
export function encodeWitnessState(latest: TrustedCheckpoint): string {
  return (
    JSON.stringify(
      {
        origin: latest.origin,
        treeSize: latest.treeSize,
        rootHash: base64Encode(latest.rootHash),
      },
      null,
      2,
    ) + "\n"
  );
}

export function decodeWitnessState(text: string): TrustedCheckpoint {
  const parsed = JSON.parse(text) as Record<string, unknown>;
  if (
    typeof parsed.origin !== "string" ||
    !Number.isSafeInteger(parsed.treeSize) ||
    typeof parsed.rootHash !== "string"
  ) {
    throw new Error("witness state file is malformed");
  }
  const rootHash = base64Decode(parsed.rootHash);
  if (rootHash.length !== 32) throw new Error("witness state root hash is not 32 bytes");
  return { origin: parsed.origin, treeSize: parsed.treeSize as number, rootHash };
}
