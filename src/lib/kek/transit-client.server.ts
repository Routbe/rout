/**
 * OpenBao Transit client (Phase 5 key custody, docs/security/OPENBAO-TRANSIT.md).
 *
 * The transit keys are non-exportable and derived: every operation carries a
 * context that binds the ciphertext to one purpose and one stored row, so a
 * wrapped blob copied to another row, purpose or deployment does not open.
 * Authentication is AppRole with role_id/secret_id read from tmpfs files at
 * login time — no OpenBao credential ever lives in an environment variable,
 * and the client token exists only in this process's memory until its lease
 * expires. Transport is HTTPS only (internal CA via OPENBAO_CA_FILE), with a
 * hard timeout, a response-size cap and no redirects.
 *
 * Every failure is the same KekProviderError: callers and logs learn that the
 * operation failed, never why in a way that distinguishes a wrong context, a
 * denied policy or a sealed cluster (no oracle). Audit events carry purpose,
 * key name, key version and outcome only — never plaintext, ciphertext,
 * context or token material.
 */
import { readFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { KekProviderError, transitKeyVersion } from "./transit-ciphertext";

export { KekProviderError, transitKeyVersion };

/** One audit event per transit operation. Deliberately free of secret material. */
export type KekAuditEvent = {
  event: "kek_transit";
  op: "encrypt" | "decrypt" | "rewrap" | "login";
  purpose: string;
  key: string;
  keyVersion: number | null;
  outcome: "ok" | "denied" | "error";
};

export type KekAuditSink = (event: KekAuditEvent) => void;

export const defaultKekAuditSink: KekAuditSink = (event) => {
  console.info(JSON.stringify(event));
};

/** Minimal transport seam so tests can run a fake Transit without a network. */
export type TransitTransport = (req: {
  method: "GET" | "POST";
  url: string;
  headers: Record<string, string>;
  body: string | null;
}) => Promise<{ status: number; body: string }>;

export type TransitClientConfig = {
  /** https origin of the OpenBao listener, e.g. https://10.10.2.21:8200 */
  addr: string;
  mount: string;
  roleIdFile: string;
  secretIdFile: string;
  caFile: string | null;
  timeoutMs?: number;
};

const MAX_RESPONSE_BYTES = 64 * 1024;
const KEY_NAME_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const MOUNT_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

function httpsTransport(caFile: string | null, timeoutMs: number): TransitTransport {
  let ca: Buffer | undefined;
  if (caFile) {
    try {
      ca = readFileSync(caFile);
    } catch {
      throw new KekProviderError();
    }
  }
  return (req) =>
    new Promise((resolve, reject) => {
      const url = new URL(req.url);
      if (url.protocol !== "https:") {
        reject(new KekProviderError());
        return;
      }
      const body = req.body === null ? null : Buffer.from(req.body, "utf8");
      const outgoing = httpsRequest(
        {
          method: req.method,
          hostname: url.hostname,
          port: url.port || 443,
          path: url.pathname,
          headers: { ...req.headers, ...(body ? { "content-length": String(body.length) } : {}) },
          ca,
          minVersion: "TLSv1.3",
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on("data", (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              outgoing.destroy(new KekProviderError());
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
          res.on("error", () => reject(new KekProviderError()));
        },
      );
      outgoing.on("timeout", () => outgoing.destroy(new KekProviderError()));
      outgoing.on("error", () => reject(new KekProviderError()));
      if (body) outgoing.write(body);
      outgoing.end();
    });
}

type TokenState = { token: string; expiresAtMs: number };

export class TransitClient {
  readonly #config: TransitClientConfig;
  readonly #transport: TransitTransport;
  readonly #audit: KekAuditSink;
  #token: TokenState | null = null;
  #loginInFlight: Promise<string> | null = null;

  constructor(config: TransitClientConfig, deps: { transport?: TransitTransport; audit?: KekAuditSink } = {}) {
    let addr: URL;
    try {
      addr = new URL(config.addr);
    } catch {
      throw new KekProviderError();
    }
    if (addr.protocol !== "https:" || addr.username || addr.password || addr.search || addr.hash || addr.pathname !== "/") {
      throw new KekProviderError();
    }
    if (!MOUNT_RE.test(config.mount) || !config.roleIdFile || !config.secretIdFile) throw new KekProviderError();
    this.#config = { ...config, addr: addr.origin };
    this.#transport = deps.transport ?? httpsTransport(config.caFile, config.timeoutMs ?? 5_000);
    this.#audit = deps.audit ?? defaultKekAuditSink;
  }

  async #login(purpose: string): Promise<string> {
    if (this.#token && this.#token.expiresAtMs > Date.now() + 30_000) return this.#token.token;
    this.#loginInFlight ??= (async () => {
      try {
        const roleId = readFileSync(this.#config.roleIdFile, "utf8").trim();
        const secretId = readFileSync(this.#config.secretIdFile, "utf8").trim();
        if (!roleId || !secretId || roleId.length > 512 || secretId.length > 512) throw new KekProviderError();
        const res = await this.#transport({
          method: "POST",
          url: `${this.#config.addr}/v1/auth/approle/login`,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ role_id: roleId, secret_id: secretId }),
        });
        if (res.status !== 200) throw new KekProviderError();
        const parsed = JSON.parse(res.body) as { auth?: { client_token?: unknown; lease_duration?: unknown } };
        const token = parsed.auth?.client_token;
        const lease = parsed.auth?.lease_duration;
        if (typeof token !== "string" || token.length < 8 || token.length > 512) throw new KekProviderError();
        const leaseMs = typeof lease === "number" && lease > 0 ? Math.min(lease, 3600) * 1000 : 300_000;
        this.#token = { token, expiresAtMs: Date.now() + leaseMs };
        this.#audit({ event: "kek_transit", op: "login", purpose, key: "", keyVersion: null, outcome: "ok" });
        return token;
      } catch (error) {
        this.#token = null;
        this.#audit({ event: "kek_transit", op: "login", purpose, key: "", keyVersion: null, outcome: "error" });
        throw error instanceof KekProviderError ? error : new KekProviderError();
      } finally {
        this.#loginInFlight = null;
      }
    })();
    return this.#loginInFlight;
  }

  async #call(
    op: "encrypt" | "decrypt" | "rewrap",
    purpose: string,
    keyName: string,
    payload: Record<string, string>,
  ): Promise<Record<string, unknown>> {
    if (!KEY_NAME_RE.test(keyName)) throw new KekProviderError();
    const attempt = async (token: string) =>
      this.#transport({
        method: "POST",
        url: `${this.#config.addr}/v1/${this.#config.mount}/${op}/${keyName}`,
        headers: { "content-type": "application/json", "x-vault-token": token },
        body: JSON.stringify(payload),
      });
    try {
      let res = await attempt(await this.#login(purpose));
      if (res.status === 403) {
        // One re-login: the lease may have been revoked or expired early.
        // A policy denial fails again identically and stays a denial.
        this.#token = null;
        res = await attempt(await this.#login(purpose));
      }
      if (res.status !== 200) {
        this.#audit({ event: "kek_transit", op, purpose, key: keyName, keyVersion: null, outcome: res.status === 403 ? "denied" : "error" });
        throw new KekProviderError();
      }
      const parsed = JSON.parse(res.body) as { data?: Record<string, unknown> };
      if (!parsed.data || typeof parsed.data !== "object") throw new KekProviderError();
      return parsed.data;
    } catch (error) {
      if (!(error instanceof KekProviderError)) {
        this.#audit({ event: "kek_transit", op, purpose, key: keyName, keyVersion: null, outcome: "error" });
      }
      throw error instanceof KekProviderError ? error : new KekProviderError();
    }
  }

  /** Wraps key material under a derived transit key, bound to `context`. */
  async encrypt(purpose: string, keyName: string, context: Uint8Array, plaintext: Uint8Array): Promise<{ ciphertext: string; keyVersion: number }> {
    if (plaintext.length === 0 || plaintext.length > 1024 || context.length === 0 || context.length > 512) throw new KekProviderError();
    const data = await this.#call("encrypt", purpose, keyName, {
      plaintext: Buffer.from(plaintext).toString("base64"),
      context: Buffer.from(context).toString("base64"),
    });
    const ciphertext = data["ciphertext"];
    if (typeof ciphertext !== "string") throw new KekProviderError();
    const keyVersion = transitKeyVersion(ciphertext);
    this.#audit({ event: "kek_transit", op: "encrypt", purpose, key: keyName, keyVersion, outcome: "ok" });
    return { ciphertext, keyVersion };
  }

  /** Unwraps key material. The caller owns and must wipe the returned bytes. */
  async decrypt(purpose: string, keyName: string, context: Uint8Array, ciphertext: string): Promise<Uint8Array> {
    const keyVersion = transitKeyVersion(ciphertext);
    if (context.length === 0 || context.length > 512) throw new KekProviderError();
    const data = await this.#call("decrypt", purpose, keyName, {
      ciphertext,
      context: Buffer.from(context).toString("base64"),
    });
    const plaintext = data["plaintext"];
    if (typeof plaintext !== "string" || plaintext.length > 2048) throw new KekProviderError();
    const out = new Uint8Array(Buffer.from(plaintext, "base64"));
    if (out.length === 0 || out.length > 1024) throw new KekProviderError();
    this.#audit({ event: "kek_transit", op: "decrypt", purpose, key: keyName, keyVersion, outcome: "ok" });
    return out;
  }

  /**
   * Rotation without plaintext: OpenBao re-wraps a ciphertext under the
   * latest key version. Only the ceremony role holds this capability; the
   * running app never does (deploy/openbao/policies/).
   */
  async rewrap(purpose: string, keyName: string, context: Uint8Array, ciphertext: string): Promise<{ ciphertext: string; keyVersion: number }> {
    transitKeyVersion(ciphertext);
    if (context.length === 0 || context.length > 512) throw new KekProviderError();
    const data = await this.#call("rewrap", purpose, keyName, {
      ciphertext,
      context: Buffer.from(context).toString("base64"),
    });
    const next = data["ciphertext"];
    if (typeof next !== "string") throw new KekProviderError();
    const keyVersion = transitKeyVersion(next);
    this.#audit({ event: "kek_transit", op: "rewrap", purpose, key: keyName, keyVersion, outcome: "ok" });
    return { ciphertext: next, keyVersion };
  }
}
