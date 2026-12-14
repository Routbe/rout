#!/usr/bin/env bun
/**
 * External tlog witness server (C2SP tlog-witness). Runs OUTSIDE
 * Infomaniak on operator-provisioned infrastructure; see
 * infra/witness/README.md for the key ceremony. No key material is in
 * this repo: the seed is read from a 0600 file the operator creates,
 * and the server refuses to start without it.
 *
 * Usage:
 *   bun scripts/tlog-witness.ts \
 *     --name witness.example.org/rout \
 *     --log-vkey 'rout.be/log+<keyid>+<base64>' \
 *     --key-file /etc/rout-witness/witness.seed \
 *     --state-file /var/lib/rout-witness/state.json \
 *     --listen 0.0.0.0 --port 8730
 *
 * Endpoints: POST /add-checkpoint (tlog-witness), GET /healthz.
 * TLS terminates at the witness host's own edge (dual-stack A+AAAA);
 * bind to a private interface behind it in production.
 */
import {
  existsSync,
  fsyncSync,
  openSync,
  closeSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
  mkdirSync,
} from "node:fs";
import { dirname } from "node:path";
import {
  WitnessService,
  decodeWitnessState,
  encodeWitnessState,
  type WitnessStateStore,
} from "../src/lib/transparency/witness-service";
import type { TrustedCheckpoint } from "../src/lib/transparency/tlog";

function arg(name: string): string {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) {
    console.error(`tlog-witness: missing ${name}`);
    process.exit(1);
  }
  return value;
}

function loadSeed(keyFile: string): Uint8Array {
  const stat = statSync(keyFile);
  if ((stat.mode & 0o077) !== 0) {
    console.error(`tlog-witness: key file ${keyFile} must be mode 0600`);
    process.exit(1);
  }
  const raw = readFileSync(keyFile);
  // Accept raw 32 bytes or 64 hex chars (with optional newline).
  const text = raw.toString("utf8").trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    return Uint8Array.from(Buffer.from(text, "hex"));
  }
  if (raw.length === 32) return new Uint8Array(raw);
  console.error("tlog-witness: key file must hold a 32-byte seed (raw or hex)");
  process.exit(1);
}

function fileStore(stateFile: string): WitnessStateStore {
  return {
    load(): TrustedCheckpoint | null {
      if (!existsSync(stateFile)) return null;
      return decodeWitnessState(readFileSync(stateFile, "utf8"));
    },
    store(latest: TrustedCheckpoint): void {
      mkdirSync(dirname(stateFile), { recursive: true });
      const tmp = `${stateFile}.tmp-${process.pid}`;
      writeFileSync(tmp, encodeWitnessState(latest), { mode: 0o600 });
      const fd = openSync(tmp, "r");
      try {
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(tmp, stateFile);
      const dirFd = openSync(dirname(stateFile), "r");
      try {
        fsyncSync(dirFd);
      } finally {
        closeSync(dirFd);
      }
    },
  };
}

const name = arg("--name");
const logVkey = arg("--log-vkey");
const keyFile = arg("--key-file");
const stateFile = arg("--state-file");
const listen = process.argv.includes("--listen") ? arg("--listen") : "127.0.0.1";
const port = Number(process.argv.includes("--port") ? arg("--port") : "8730");
if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
  console.error("tlog-witness: bad --port");
  process.exit(1);
}

const service = new WitnessService({
  name,
  secretKey: loadSeed(keyFile),
  logVkey,
  store: fileStore(stateFile),
});

const server = Bun.serve({
  hostname: listen,
  port,
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/healthz") {
      return Response.json({
        ok: !service.poisoned,
        name: service.name,
        origin: service.origin,
        latestSize: service.latest?.treeSize ?? 0,
      });
    }
    if (request.method === "POST" && url.pathname === "/add-checkpoint") {
      const declared = Number(request.headers.get("content-length") ?? "0");
      if (declared > 64 * 1024) return new Response("body too large\n", { status: 400 });
      const body = await request.text();
      if (body.length > 64 * 1024) return new Response("body too large\n", { status: 400 });
      const result = service.addCheckpoint(body);
      if (result.status === 200) {
        return new Response(result.cosignatureLine, {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }
      if (result.status === 409) {
        return new Response(`${result.latestSize}\n`, {
          status: 409,
          headers: { "content-type": "text/plain" },
        });
      }
      return new Response(`${result.error}\n`, {
        status: result.status,
        headers: { "content-type": "text/plain" },
      });
    }
    return new Response("not found\n", { status: 404 });
  },
});

console.log(
  `tlog-witness ${service.name} for ${service.origin} listening on ${server.hostname}:${server.port} latestSize=${service.latest?.treeSize ?? 0}`,
);
