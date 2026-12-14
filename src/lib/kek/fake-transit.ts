/**
 * In-memory fake OpenBao Transit for tests only. It models the properties
 * the integration relies on — derived keys (context binds the ciphertext),
 * versioned ciphertexts (vault:vN:...), rotation + rewrap without plaintext
 * leaving the "server", AppRole login and per-role policy denial — without
 * a network, a real OpenBao or any real key material. Production code never
 * imports this file; a test asserts that.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import type { TransitTransport } from "./transit-client.server";

export type FakeRole = "rout-app" | "rout-admin" | "rout-kek-rewrap";

const KEY_NAMES = ["rout-vault-seed", "rout-profile-field", "rout-psp", "rout-support-credential"] as const;

const ALLOWED: Record<FakeRole, Set<string>> = {
  "rout-app": new Set(KEY_NAMES.flatMap((k) => [`transit/encrypt/${k}`, `transit/decrypt/${k}`])),
  "rout-admin": new Set(),
  "rout-kek-rewrap": new Set(KEY_NAMES.map((k) => `transit/rewrap/${k}`)),
};

export class FakeTransit {
  readonly #masters = new Map<string, Map<number, Buffer>>();
  readonly #latest = new Map<string, number>();
  readonly #tokens = new Map<string, FakeRole>();
  #tokenSeq = 0;
  /** Every request path, for assertions. Never bodies. */
  readonly requests: string[] = [];

  constructor() {
    for (const name of KEY_NAMES) {
      this.#masters.set(name, new Map([[1, randomBytes(32)]]));
      this.#latest.set(name, 1);
    }
  }

  rotate(keyName: string): number {
    const next = (this.#latest.get(keyName) ?? 1) + 1;
    this.#masters.get(keyName)?.set(next, randomBytes(32));
    this.#latest.set(keyName, next);
    return next;
  }

  #derivedKey(keyName: string, version: number, context: Buffer): Buffer {
    const master = this.#masters.get(keyName)?.get(version);
    if (!master) throw new Error("unknown key version");
    return Buffer.from(hkdfSync("sha256", master, context, `fake-transit:${keyName}`, 32));
  }

  #encrypt(keyName: string, context: Buffer, plaintext: Buffer): string {
    const version = this.#latest.get(keyName) ?? 1;
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.#derivedKey(keyName, version, context), nonce);
    const body = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    return `vault:v${version}:${Buffer.concat([nonce, body]).toString("base64")}`;
  }

  #decrypt(keyName: string, context: Buffer, ciphertext: string): Buffer {
    const match = /^vault:v([0-9]+):(.+)$/.exec(ciphertext);
    if (!match) throw new Error("bad ciphertext");
    const raw = Buffer.from(match[2]!, "base64");
    const nonce = raw.subarray(0, 12);
    const tag = raw.subarray(raw.length - 16);
    const body = raw.subarray(12, raw.length - 16);
    const decipher = createDecipheriv("aes-256-gcm", this.#derivedKey(keyName, Number(match[1]), context), nonce);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  }

  readonly transport: TransitTransport = async (req) => {
    const path = new URL(req.url).pathname.replace(/^\/v1\//, "");
    this.requests.push(path);
    const body = req.body ? (JSON.parse(req.body) as Record<string, string>) : {};
    if (path === "auth/approle/login") {
      const role = body["role_id"] as FakeRole;
      if (!ALLOWED[role] || body["secret_id"] !== `fake-secret-${role}`) {
        return { status: 403, body: JSON.stringify({ errors: ["permission denied"] }) };
      }
      const token = `fake-token-${++this.#tokenSeq}`;
      this.#tokens.set(token, role);
      return { status: 200, body: JSON.stringify({ auth: { client_token: token, lease_duration: 3600 } }) };
    }
    const role = this.#tokens.get(req.headers["x-vault-token"] ?? "");
    if (!role || !ALLOWED[role].has(path)) {
      return { status: 403, body: JSON.stringify({ errors: ["permission denied"] }) };
    }
    const [, op, keyName] = path.split("/");
    try {
      const context = Buffer.from(body["context"] ?? "", "base64");
      if (op === "encrypt") {
        const ciphertext = this.#encrypt(keyName!, context, Buffer.from(body["plaintext"] ?? "", "base64"));
        return { status: 200, body: JSON.stringify({ data: { ciphertext } }) };
      }
      if (op === "decrypt") {
        const plaintext = this.#decrypt(keyName!, context, body["ciphertext"] ?? "");
        return { status: 200, body: JSON.stringify({ data: { plaintext: plaintext.toString("base64") } }) };
      }
      if (op === "rewrap") {
        const plaintext = this.#decrypt(keyName!, context, body["ciphertext"] ?? "");
        const ciphertext = this.#encrypt(keyName!, context, plaintext);
        plaintext.fill(0);
        return { status: 200, body: JSON.stringify({ data: { ciphertext } }) };
      }
    } catch {
      return { status: 400, body: JSON.stringify({ errors: ["invalid ciphertext"] }) };
    }
    return { status: 404, body: JSON.stringify({ errors: ["no handler"] }) };
  };
}

/** Writes fake AppRole files into a temp dir shape the provider can read. */
export function fakeRoleEnv(role: FakeRole, dir: string): Record<string, string> {
  return {
    ROUT_KEK_PROVIDER: "openbao-transit",
    OPENBAO_ADDR: "https://openbao.invalid:8200",
    OPENBAO_ROLE_ID_FILE: `${dir}/role-id`,
    OPENBAO_SECRET_ID_FILE: `${dir}/secret-id`,
    // Consumed by the test to write the files; not read by production code.
    __FAKE_ROLE: role,
  };
}
