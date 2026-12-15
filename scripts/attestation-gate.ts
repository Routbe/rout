#!/usr/bin/env bun
/**
 * systemd ExecStartPre attestation gate (see
 * src/lib/transparency/attestation-gate.ts and
 * docs/security/HERMETIC-WITNESS-ATTESTATION.md).
 *
 * Usage:
 *   bun scripts/attestation-gate.ts \
 *     --manifest /etc/rout/release-manifest.json \
 *     --policy /etc/rout/attestation-policy.json \
 *     --state /var/lib/rout/attestation/trusted-checkpoint.json \
 *     [--allow-first-checkpoint]   # provisioning ceremony only
 *
 * Exit 0 only when the Cosign signature AND the live witness-cosigned
 * tlog inclusion proof both verify. Any failure, timeout, missing
 * file or unreachable log exits 1 and systemd refuses the start.
 * The trusted checkpoint state is updated atomically (tmp + fsync +
 * rename) only after a full pass.
 */
import { execFile } from "node:child_process";
import { existsSync, readFileSync, renameSync, writeFileSync, fsyncSync, openSync, closeSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import {
  verifyAttestation,
  type AttestationPolicy,
  type ReleaseManifest,
} from "../src/lib/transparency/attestation-gate";
import {
  base64Decode,
  type TrustedCheckpoint,
} from "../src/lib/transparency/tlog";

function arg(name: string): string {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) {
    console.error(`attestation-gate: missing ${name}`);
    process.exit(1);
  }
  return value;
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

function loadTrusted(statePath: string): TrustedCheckpoint | null {
  if (!existsSync(statePath)) return null;
  const parsed = readJson(statePath) as Record<string, unknown>;
  if (
    typeof parsed.origin !== "string" ||
    !Number.isSafeInteger(parsed.treeSize) ||
    typeof parsed.rootHash !== "string"
  ) {
    throw new Error(`trusted checkpoint state ${statePath} is malformed`);
  }
  const rootHash = base64Decode(parsed.rootHash);
  if (rootHash.length !== 32) throw new Error("trusted root hash is not 32 bytes");
  return { origin: parsed.origin, treeSize: parsed.treeSize as number, rootHash };
}

function storeTrusted(statePath: string, next: { origin: string; treeSize: number; rootHash: string }): void {
  mkdirSync(dirname(statePath), { recursive: true });
  const tmp = `${statePath}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  const fd = openSync(tmp, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, statePath);
  const dirFd = openSync(dirname(statePath), "r");
  try {
    fsyncSync(dirFd);
  } finally {
    closeSync(dirFd);
  }
}

async function fetcher(url: string): Promise<Uint8Array> {
  const response = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
    headers: { accept: "text/plain, application/json, application/octet-stream" },
  });
  if (!response.ok) throw new Error(`GET ${url} -> HTTP ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
}

function cosignRunner(binary: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(binary, args, { timeout: 60_000 }, (error, stdout, stderr) => {
      if (error) {
        reject(new Error(`${binary} ${args.join(" ")} failed: ${stderr || stdout || error.message}`));
      } else {
        resolve();
      }
    });
  });
}

async function main(): Promise<void> {
  const manifestPath = arg("--manifest");
  const policyPath = arg("--policy");
  const statePath = arg("--state");
  const allowFirstCheckpoint = process.argv.includes("--allow-first-checkpoint");

  const manifest = readJson(manifestPath) as ReleaseManifest;
  const policy = readJson(policyPath) as AttestationPolicy;
  const trusted = loadTrusted(statePath);

  const verdict = await verifyAttestation({
    manifest,
    policy,
    trusted,
    allowFirstCheckpoint,
    nowSeconds: Math.floor(Date.now() / 1000),
    fetcher,
    cosignRunner,
  });

  storeTrusted(statePath, verdict.nextTrusted);
  console.log(
    JSON.stringify({
      attestation: "pass",
      digest: verdict.digest,
      commit: verdict.commit,
      leafIndex: verdict.leafIndex,
      treeSize: verdict.treeSize,
      witnesses: verdict.witnesses,
    }),
  );
}

main().catch((error: unknown) => {
  console.error(
    `attestation-gate: REFUSED: ${error instanceof Error ? error.message : String(error)}`,
  );
  process.exit(1);
});
