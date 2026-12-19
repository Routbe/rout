import { AwsClient } from "aws4fetch";
import { storageFailureCode, storageNetworkCode } from "./storage-errors";
import { decryptObject, encryptObject, isEnvelopeMetadata } from "./envelope";
import { openBaoTransitClient, transitConfigured } from "./transit-client.server";

/**
 * S3-compatible Object Storage. Legacy default: Scaleway fr-par.
 * STORAGE_PROVIDER=infomaniak selects Infomaniak Object Storage with
 * mandatory OpenBao Transit envelope encryption (envelope.ts); the
 * Scaleway exit is staged and defaults preserve today's behaviour.
 *
 * Three buckets, strictly separated:
 * - client   → member data: profile photos, app media, temporary QR files
 * - internal → ROUT's own assets: press kit, official logos (admins only)
 * - default  → general fallback
 *
 * Env is read lazily per call (Worker/Vercel inject it per request).
 */
export type BucketKind = "client" | "internal" | "default";

/**
 * Provider-agnostic resolution: the generic S3_* names win, the SCALEWAY_* names are a runtime
 * fallback only. Credentials resolve as one pair from one family (never a key of one provider
 * with the secret of another). A bucket of a specific kind beats the shared bucket name, so the
 * client and internal buckets never collapse into one when both kinds are configured.
 */
const BUCKET_ENV: Record<BucketKind, readonly string[]> = {
  client: ["S3_CLIENT_BUCKET", "SCALEWAY_CLIENT_BUCKET"],
  internal: ["S3_INTERNAL_BUCKET", "SCALEWAY_INTERNAL_BUCKET"],
  default: ["S3_DEFAULT_BUCKET", "SCALEWAY_DEFAULT_BUCKET"],
};
const SHARED_BUCKET_ENV = ["S3_BUCKET_NAME", "SCALEWAY_DEFAULT_BUCKET"] as const;

type Env = Record<string, string | undefined>;
const first = (env: Env, names: readonly string[]) => names.map((n) => env[n]).find((v) => typeof v === "string" && v.trim() !== "")?.trim();

export class StorageNotConfigured extends Error {
  constructor() {
    super("not_configured: Object Storage (S3) — bestandsopslag is nog niet ingesteld (sleutels of bucket ontbreken). Uploaden, ook van video's, kan pas zodra die zijn toegevoegd.");
    this.name = "StorageNotConfigured";
  }
}

export type StorageConfig = {
  accessKeyId: string; secretAccessKey: string; region: string; endpoint: string;
  source: "s3" | "scaleway" | "infomaniak";
};

/** Selected provider; unknown values fail closed (null config). */
export function storageProvider(env: Env): "legacy" | "scaleway" | "infomaniak" | "invalid" {
  const v = env["STORAGE_PROVIDER"]?.trim().toLowerCase();
  if (v === undefined || v === "") return "legacy";
  if (v === "infomaniak" || v === "scaleway") return v;
  return "invalid";
}

const INFOMANIAK_BUCKET_ENV: Record<BucketKind, string> = {
  client: "INFOMANIAK_S3_CLIENT_BUCKET",
  internal: "INFOMANIAK_S3_INTERNAL_BUCKET",
  default: "INFOMANIAK_S3_DEFAULT_BUCKET",
};

function infomaniakConfig(env: Env): StorageConfig | null {
  const accessKeyId = first(env, ["INFOMANIAK_S3_ACCESS_KEY_ID"]);
  const secretAccessKey = first(env, ["INFOMANIAK_S3_SECRET_ACCESS_KEY"]);
  const endpoint = first(env, ["INFOMANIAK_S3_ENDPOINT"])?.replace(/\/$/, "");
  const region = first(env, ["INFOMANIAK_S3_REGION"]);
  // No defaults and no guessing: endpoint/region are operator-supplied,
  // the host must be Infomaniak's, and Transit must be configured or
  // envelope encryption (mandatory on this provider) cannot happen.
  if (!accessKeyId || !secretAccessKey || !endpoint || !region) return null;
  let url: URL;
  try { url = new URL(endpoint); } catch { return null; }
  if (url.protocol !== "https:" || !/(^|\.)infomaniak\.(cloud|ch)$/.test(url.hostname)) return null;
  if (!transitConfigured(env)) return null;
  return { accessKeyId, secretAccessKey, region, endpoint, source: "infomaniak" };
}

/** Pure resolver over an env map (exported for tests). */
export function resolveStorageConfig(env: Env): StorageConfig | null {
  const provider = storageProvider(env);
  if (provider === "invalid") return null;
  if (provider === "infomaniak") return infomaniakConfig(env);
  if (provider === "scaleway") {
    const id = first(env, ["SCALEWAY_ACCESS_KEY"]);
    const secret = first(env, ["SCALEWAY_SECRET_KEY"]);
    if (!id || !secret) return null;
    const region = first(env, ["SCALEWAY_REGION"]) ?? "fr-par";
    const endpoint = (first(env, ["SCALEWAY_ENDPOINT"]) ?? `https://s3.${region}.scw.cloud`).replace(/\/$/, "");
    return { accessKeyId: id, secretAccessKey: secret, region, endpoint, source: "scaleway" };
  }
  const generic = { id: first(env, ["S3_ACCESS_KEY_ID"]), secret: first(env, ["S3_SECRET_ACCESS_KEY"]) };
  const legacy = { id: first(env, ["SCALEWAY_ACCESS_KEY"]), secret: first(env, ["SCALEWAY_SECRET_KEY"]) };
  const pair = generic.id && generic.secret ? { ...generic, source: "s3" as const } : legacy.id && legacy.secret ? { ...legacy, source: "scaleway" as const } : null;
  if (!pair) return null;
  const region = first(env, ["S3_REGION", "SCALEWAY_REGION"]) ?? "fr-par";
  const endpoint = (first(env, ["S3_ENDPOINT", "SCALEWAY_ENDPOINT"]) ?? `https://s3.${region}.scw.cloud`).replace(/\/$/, "");
  return { accessKeyId: pair.id!, secretAccessKey: pair.secret!, region, endpoint, source: pair.source };
}

/** Bucket for a kind. Infomaniak mode reads only INFOMANIAK_S3_* buckets:
 *  kinds never collapse into a Scaleway bucket during the exit. */
export function resolveBucket(env: Env, kind: BucketKind): string | undefined {
  if (storageProvider(env) === "infomaniak") {
    return first(env, [INFOMANIAK_BUCKET_ENV[kind], "INFOMANIAK_S3_DEFAULT_BUCKET"]);
  }
  return first(env, BUCKET_ENV[kind]) ?? first(env, SHARED_BUCKET_ENV);
}

function config() {
  return resolveStorageConfig(process.env);
}

export function storageConfigured(kind: BucketKind = "client"): boolean {
  return Boolean(config() && resolveBucket(process.env, kind));
}

function resolve(kind: BucketKind) {
  const cfg = config();
  const bucket = resolveBucket(process.env, kind);
  if (!cfg || !bucket) throw new StorageNotConfigured();
  const client = new AwsClient({
    accessKeyId: cfg.accessKeyId,
    secretAccessKey: cfg.secretAccessKey,
    region: cfg.region,
    service: "s3",
  });
  return { client, bucket, endpoint: cfg.endpoint, region: cfg.region, source: cfg.source };
}

function encodeKey(key: string) {
  return key.split("/").map(encodeURIComponent).join("/");
}

/** Public URL — only readable for objects uploaded with `publicRead`.
 *  Virtual-hosted on Scaleway's default endpoint; path-style elsewhere.
 *  Envelope-encrypted (Infomaniak) objects are never public: see putObject. */
export function publicUrl(kind: BucketKind, key: string): string {
  const { bucket, region, endpoint, source } = resolve(kind);
  if (source === "scaleway" && endpoint === `https://s3.${region}.scw.cloud`) {
    return `https://${bucket}.s3.${region}.scw.cloud/${encodeKey(key)}`;
  }
  return `${endpoint}/${bucket}/${encodeKey(key)}`;
}

export async function putObject(
  kind: BucketKind,
  key: string,
  body: Uint8Array,
  opts: { contentType: string; publicRead?: boolean; metadata?: Record<string, string>; cacheControl?: string },
): Promise<void> {
  const { client, bucket, endpoint, source } = resolve(kind);
  let payload = body;
  const metadata: Record<string, string> = { ...(opts.metadata ?? {}) };
  if (source === "infomaniak") {
    // Mandatory envelope encryption: public-read and plaintext writes do
    // not exist on this provider. Public assets need a separate,
    // explicitly public bucket design before cutover (runbook).
    if (opts.publicRead) throw new Error("publicRead is refused on Infomaniak storage (envelope encryption is mandatory)");
    const sealed = await encryptObject(openBaoTransitClient(), kind, key, body, opts.contentType);
    payload = sealed.ciphertext;
    Object.assign(metadata, sealed.metadata);
  }
  const headers: Record<string, string> = {
    "content-type": source === "infomaniak" ? "application/octet-stream" : opts.contentType,
    "content-length": String(payload.byteLength),
    "cache-control": source === "infomaniak" ? "private, no-store" : (opts.cacheControl ?? "public, max-age=31536000, immutable"),
  };
  if (opts.publicRead) headers["x-amz-acl"] = "public-read";
  for (const [k, v] of Object.entries(metadata)) headers[`x-amz-meta-${k}`] = v;
  let res: Response;
  try {
  res = await client.fetch(`${endpoint}/${bucket}/${encodeKey(key)}`, {
    method: "PUT",
    headers,
    body: payload as BodyInit,
    signal: AbortSignal.timeout(10000),
  });
  } catch (error) {
    console.error("[storage] PUT failed", { kind, code: storageNetworkCode(error) });
    throw new Error("Upload naar opslag mislukt: verbinding niet beschikbaar.");
  }
  if (!res.ok) {
    const text = await res.text();
    console.error("[storage] PUT failed", { kind, status: res.status, code: storageFailureCode(text) });
    throw new Error(`Upload naar opslag mislukt (${res.status}).`);
  }
}

export async function deleteObject(kind: BucketKind, key: string): Promise<void> {
  const { client, bucket, endpoint } = resolve(kind);
  const res = await client.fetch(`${endpoint}/${bucket}/${encodeKey(key)}`, { method: "DELETE", signal: AbortSignal.timeout(10000) });
  if (!res.ok && res.status !== 404) {
    console.error(`[storage] DELETE ${bucket}/${key} failed [${res.status}]`);
    throw new Error(`Verwijderen uit opslag mislukt (${res.status}).`);
  }
}

/** First-party streaming: do not redirect a visitor to the storage provider.
 *  Envelope-encrypted objects are decrypted here; a plaintext object on
 *  the Infomaniak provider is a policy violation and fails closed. */
export async function getObject(kind: BucketKind, key: string): Promise<Response> {
  const { client, bucket, endpoint, source } = resolve(kind);
  const res = await client.fetch(`${endpoint}/${bucket}/${encodeKey(key)}`, { method: "GET", signal: AbortSignal.timeout(10000) });
  if (!res.ok) return res;
  const meta: Record<string, string | null> = {};
  for (const name of ["rout-envelope", "rout-wrapped-dek", "rout-iv", "rout-sha256", "rout-content-type"]) {
    meta[name] = res.headers.get(`x-amz-meta-${name}`);
  }
  if (!isEnvelopeMetadata(meta)) {
    if (source === "infomaniak") {
      console.error("[storage] plaintext object on Infomaniak provider refused", { kind });
      return new Response(null, { status: 502 });
    }
    return res;
  }
  try {
    const ciphertext = new Uint8Array(await res.arrayBuffer());
    const { plaintext, contentType } = await decryptObject(openBaoTransitClient(), kind, key, ciphertext, meta);
    return new Response(plaintext as BodyInit, {
      status: 200,
      headers: { "content-type": contentType, "cache-control": "private, no-store" },
    });
  } catch (error) {
    console.error("[storage] envelope decrypt failed", { kind, code: storageNetworkCode(error) });
    return new Response(null, { status: 502 });
  }
}

/** Short-lived presigned GET for private objects. */
export async function presignedGetUrl(kind: BucketKind, key: string, expiresSeconds = 300): Promise<string> {
  const { client, bucket, endpoint, source } = resolve(kind);
  // A presigned URL would hand out ciphertext (or bypass decryption
  // policy); callers must stream through getObject after cutover.
  if (source === "infomaniak") throw new Error("presigned GET is refused on Infomaniak storage; stream via getObject");
  const url = new URL(`${endpoint}/${bucket}/${encodeKey(key)}`);
  url.searchParams.set("X-Amz-Expires", String(expiresSeconds));
  const signed = await client.sign(url.toString(), { method: "GET", aws: { signQuery: true } });
  return signed.url;
}

/* ------------------------------------------------------------ validation */

export const IMAGE_TYPES = ["image/jpeg", "image/png", "image/webp", "image/gif"] as const;
export const SHARE_TYPES = [...IMAGE_TYPES, "application/pdf", "audio/mpeg"] as const;
export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

const EXT: Record<string, string> = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp",
  "image/gif": "gif",
  "application/pdf": "pdf",
  "audio/mpeg": "mp3",
};
export const extFor = (type: string) => EXT[type] ?? "bin";

/** Detects the real type from the first bytes; never trusts the client label. */
export function sniffType(b: Uint8Array): string | null {
  const s = (i: number, ...v: number[]) => v.every((x, j) => b[i + j] === x);
  if (s(0, 0xff, 0xd8, 0xff)) return "image/jpeg";
  if (s(0, 0x89, 0x50, 0x4e, 0x47)) return "image/png";
  if (s(0, 0x47, 0x49, 0x46, 0x38)) return "image/gif";
  if (s(0, 0x52, 0x49, 0x46, 0x46) && s(8, 0x57, 0x45, 0x42, 0x50)) return "image/webp";
  if (s(0, 0x25, 0x50, 0x44, 0x46)) return "application/pdf";
  if (s(0, 0x49, 0x44, 0x33) || s(0, 0xff, 0xfb) || s(0, 0xff, 0xf3) || s(0, 0xff, 0xf2)) return "audio/mpeg";
  return null;
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Short-lived presigned PUT so the browser uploads straight to storage. */
export async function presignedPutUrl(kind: BucketKind, key: string, contentType: string, expiresSeconds = 300): Promise<string> {
  const { client, bucket, endpoint, source } = resolve(kind);
  // Browser-direct upload would store plaintext, bypassing the envelope.
  if (source === "infomaniak") throw new Error("presigned PUT is refused on Infomaniak storage (envelope encryption is mandatory)");
  const url = new URL(`${endpoint}/${bucket}/${encodeKey(key)}`);
  url.searchParams.set("X-Amz-Expires", String(expiresSeconds));
  const signed = await client.sign(url.toString(), { method: "PUT", headers: { "content-type": contentType }, aws: { signQuery: true } });
  return signed.url;
}
