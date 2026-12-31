/**
 * OpenBao Transit adapter for per-user keys (CEILING-4).
 *
 * Configuration (all fail-closed; anything missing or unknown refuses):
 *   ROUT_KEK_PROVIDER=openbao-transit   enables the ZK layer. Unset or
 *                                        any other value = legacy mode,
 *                                        every operation refuses. There
 *                                        is no env-KEK fallback.
 *   OPENBAO_ADDR                         https origin of the listener
 *   OPENBAO_TRANSIT_MOUNT                default "transit"
 *   OPENBAO_ROLE_ID_FILE / OPENBAO_SECRET_ID_FILE
 *                                        AppRole files on tmpfs; no
 *                                        OpenBao credential in env
 *   OPENBAO_CA_FILE                      optional internal CA
 *
 * Admin mode (rout-admin) refuses always: key destruction and DEK unwrap
 * never happen on the admin edge. Policies: deploy/openbao/policies/
 * rout-zkdb-app.hcl (encrypt/decrypt/hmac only) and rout-zkdb-shred.hcl
 * (key create/config/delete for the shredding worker only). The running
 * app must not hold delete rights on user keys.
 *
 * Every failure is the same ZkUnavailableError: no oracle distinguishing
 * sealed cluster, denied policy, wrong context or destroyed key.
 */
import { readFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { appMode } from "@/shared/lib/app-mode";
import {
  TRANSIT_CIPHERTEXT_RE,
  ZkUnavailableError,
  userTransitKeyName,
  type UserKeyTransitPort,
} from "./port";

export type ZkTransitTransport = (req: {
  method: "GET" | "POST" | "DELETE";
  url: string;
  headers: Record<string, string>;
  body: string | null;
}) => Promise<{ status: number; body: string }>;

const MAX_RESPONSE_BYTES = 64 * 1024;
const MOUNT_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const BLIND_INDEX_KEY = "rout-blind-index";
const enc = new TextEncoder();

function httpsTransport(caFile: string | null, timeoutMs: number): ZkTransitTransport {
  let ca: Buffer | undefined;
  if (caFile) {
    try {
      ca = readFileSync(caFile);
    } catch {
      throw new ZkUnavailableError();
    }
  }
  return (req) =>
    new Promise((resolve, reject) => {
      const url = new URL(req.url);
      if (url.protocol !== "https:") {
        reject(new ZkUnavailableError());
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
              outgoing.destroy(new ZkUnavailableError());
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () =>
            resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
          );
          res.on("error", () => reject(new ZkUnavailableError()));
        },
      );
      outgoing.on("timeout", () => outgoing.destroy(new ZkUnavailableError()));
      outgoing.on("error", () => reject(new ZkUnavailableError()));
      if (body) outgoing.write(body);
      outgoing.end();
    });
}

type Env = Record<string, string | undefined>;

export class OpenBaoUserKeyTransit implements UserKeyTransitPort {
  readonly #addr: string;
  readonly #mount: string;
  readonly #roleIdFile: string;
  readonly #secretIdFile: string;
  readonly #transport: ZkTransitTransport;
  #token: { value: string; expiresAtMs: number } | null = null;
  #loginInFlight: Promise<string> | null = null;

  constructor(env: Env = process.env, deps: { transport?: ZkTransitTransport; mode?: string } = {}) {
    if ((deps.mode ?? appMode()) === "admin") throw new ZkUnavailableError();
    if (env["ROUT_KEK_PROVIDER"]?.trim() !== "openbao-transit") throw new ZkUnavailableError();
    let addr: URL;
    try {
      addr = new URL(env["OPENBAO_ADDR"]?.trim() ?? "");
    } catch {
      throw new ZkUnavailableError();
    }
    if (addr.protocol !== "https:" || addr.username || addr.password || addr.search || addr.hash || addr.pathname !== "/") {
      throw new ZkUnavailableError();
    }
    this.#addr = addr.origin;
    this.#mount = env["OPENBAO_TRANSIT_MOUNT"]?.trim() || "transit";
    if (!MOUNT_RE.test(this.#mount)) throw new ZkUnavailableError();
    this.#roleIdFile = env["OPENBAO_ROLE_ID_FILE"]?.trim() ?? "";
    this.#secretIdFile = env["OPENBAO_SECRET_ID_FILE"]?.trim() ?? "";
    if (!this.#roleIdFile || !this.#secretIdFile) throw new ZkUnavailableError();
    this.#transport = deps.transport ?? httpsTransport(env["OPENBAO_CA_FILE"]?.trim() || null, 5_000);
  }

  async #login(): Promise<string> {
    if (this.#token && this.#token.expiresAtMs > Date.now() + 30_000) return this.#token.value;
    this.#loginInFlight ??= (async () => {
      try {
        const roleId = readFileSync(this.#roleIdFile, "utf8").trim();
        const secretId = readFileSync(this.#secretIdFile, "utf8").trim();
        if (!roleId || !secretId || roleId.length > 512 || secretId.length > 512) {
          throw new ZkUnavailableError();
        }
        const res = await this.#transport({
          method: "POST",
          url: `${this.#addr}/v1/auth/approle/login`,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ role_id: roleId, secret_id: secretId }),
        });
        if (res.status !== 200) throw new ZkUnavailableError();
        const parsed = JSON.parse(res.body) as { auth?: { client_token?: unknown; lease_duration?: unknown } };
        const token = parsed.auth?.client_token;
        const lease = parsed.auth?.lease_duration;
        if (typeof token !== "string" || token.length < 8 || token.length > 512) {
          throw new ZkUnavailableError();
        }
        const leaseMs = typeof lease === "number" && lease > 0 ? Math.min(lease, 3600) * 1000 : 300_000;
        this.#token = { value: token, expiresAtMs: Date.now() + leaseMs };
        return token;
      } catch (error) {
        this.#token = null;
        throw error instanceof ZkUnavailableError ? error : new ZkUnavailableError();
      } finally {
        this.#loginInFlight = null;
      }
    })();
    return this.#loginInFlight;
  }

  async #call(
    method: "GET" | "POST" | "DELETE",
    path: string,
    payload: Record<string, unknown> | null,
    okStatuses: readonly number[] = [200, 204],
  ): Promise<{ status: number; data: Record<string, unknown> | null }> {
    const attempt = async (token: string) =>
      this.#transport({
        method,
        url: `${this.#addr}/v1/${this.#mount}/${path}`,
        headers: { "content-type": "application/json", "x-vault-token": token },
        body: payload === null ? null : JSON.stringify(payload),
      });
    try {
      let res = await attempt(await this.#login());
      if (res.status === 403) {
        this.#token = null;
        res = await attempt(await this.#login());
      }
      if (!okStatuses.includes(res.status)) throw new ZkUnavailableError();
      if (!res.body) return { status: res.status, data: null };
      const parsed = JSON.parse(res.body) as { data?: Record<string, unknown> };
      return { status: res.status, data: parsed.data ?? null };
    } catch (error) {
      throw error instanceof ZkUnavailableError ? error : new ZkUnavailableError();
    }
  }

  async provisionUserKey(userId: string): Promise<void> {
    const name = userTransitKeyName(userId);
    // Idempotent and least-privilege: the app policy is read-only
    // on user keys (key creation belongs to the provision/shred
    // role; an update grant would also match /config and /rotate
    // through glob prefix matching). Read first; only create when
    // absent — under the app role that fails closed, which is the
    // signal provisioning skipped the provision worker — then
    // verify the properties either way.
    const existing = await this.#call("GET", `keys/${name}`, null, [200, 404]);
    if (existing.status === 404) {
      await this.#call("POST", `keys/${name}`, {
        type: "aes256-gcm96",
        derived: true,
        exportable: false,
        allow_plaintext_backup: false,
      });
      // deletion_allowed is not a create parameter a real OpenBao
      // honours (it silently stays false); it is set through the
      // config endpoint, which only the provision/shred role may
      // call. Without this, crypto-shredding could never delete.
      await this.#call("POST", `keys/${name}/config`, {
        deletion_allowed: true,
      });
    }
    // Read back and verify the properties shredding relies on; a key that
    // is exportable or backup-able would silently void the promise.
    const { data } = existing.status === 200
      ? existing
      : await this.#call("GET", `keys/${name}`, null);
    if (
      !data ||
      data["deletion_allowed"] !== true ||
      data["exportable"] !== false ||
      data["allow_plaintext_backup"] !== false ||
      data["derived"] !== true
    ) {
      throw new ZkUnavailableError();
    }
  }

  #context(userId: string): string {
    return Buffer.from(enc.encode(`rout-zkdb-dek-wrap-v1|${userId}`)).toString("base64");
  }

  async wrapDek(userId: string, dek: Uint8Array): Promise<{ ciphertext: string; keyVersion: number }> {
    if (dek.length !== 32) throw new ZkUnavailableError();
    const { data } = await this.#call("POST", `encrypt/${userTransitKeyName(userId)}`, {
      plaintext: Buffer.from(dek).toString("base64"),
      context: this.#context(userId),
    });
    const ciphertext = data?.["ciphertext"];
    if (typeof ciphertext !== "string" || !TRANSIT_CIPHERTEXT_RE.test(ciphertext)) {
      throw new ZkUnavailableError();
    }
    return { ciphertext, keyVersion: Number(TRANSIT_CIPHERTEXT_RE.exec(ciphertext)![1]) };
  }

  async unwrapDek(userId: string, wrappedDek: string): Promise<Uint8Array> {
    if (!TRANSIT_CIPHERTEXT_RE.test(wrappedDek)) throw new ZkUnavailableError();
    const { data } = await this.#call("POST", `decrypt/${userTransitKeyName(userId)}`, {
      ciphertext: wrappedDek,
      context: this.#context(userId),
    });
    const plaintext = data?.["plaintext"];
    if (typeof plaintext !== "string" || plaintext.length > 2048) throw new ZkUnavailableError();
    const out = new Uint8Array(Buffer.from(plaintext, "base64"));
    if (out.length !== 32) throw new ZkUnavailableError();
    return out;
  }

  async destroyUserKey(userId: string): Promise<void> {
    const name = userTransitKeyName(userId);
    const existing = await this.#call("GET", `keys/${name}`, null, [200, 404]);
    if (existing.status === 404) return; // already destroyed: idempotent
    await this.#call("POST", `keys/${name}/config`, { deletion_allowed: true });
    await this.#call("DELETE", `keys/${name}`, null);
    // Verify gone before claiming shredding: a delete that silently did
    // not happen is the one failure this whole design exists to prevent.
    const after = await this.#call("GET", `keys/${name}`, null, [404]);
    if (after.status !== 404) throw new ZkUnavailableError();
  }

  async blindIndexHmac(input: Uint8Array): Promise<Uint8Array> {
    if (input.length === 0 || input.length > 1024) throw new ZkUnavailableError();
    const { data } = await this.#call("POST", `hmac/${BLIND_INDEX_KEY}`, {
      input: Buffer.from(input).toString("base64"),
      algorithm: "sha2-256",
    });
    const value = data?.["hmac"];
    // A real OpenBao returns vault:vN:<base64> (proven in the
    // neon-exit CI); hex is accepted too so a future encoding
    // change fails neither way. Either must decode to 32 bytes.
    const match = typeof value === "string"
      ? /^vault:v[1-9][0-9]*:([A-Za-z0-9+/=_-]{16,128})$/.exec(value)
      : null;
    if (!match) throw new ZkUnavailableError();
    const encoded = match[1]!;
    const out = /^[0-9a-f]{64}$/.test(encoded)
      ? Uint8Array.from({ length: 32 }, (_, i) =>
          Number.parseInt(encoded.slice(i * 2, i * 2 + 2), 16))
      : new Uint8Array(Buffer.from(encoded, "base64"));
    if (out.length !== 32) throw new ZkUnavailableError();
    return out;
  }
}
