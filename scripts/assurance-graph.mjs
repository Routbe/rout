#!/usr/bin/env node
/**
 * Assurance Graph CLI (see docs/security/ASSURANCE-GRAPH.md).
 *
 *   node scripts/assurance-graph.mjs evidence --kind <kind> --out <file>
 *       --report <path>... --source <path>... [--source-dir <dir>...]
 *       [--fact key=value]...
 *   node scripts/assurance-graph.mjs build --container <digests.json>
 *       --sbom <file> --provenance <file> --evidence-dir <dir> --out <graph.json>
 *   node scripts/assurance-graph.mjs verify --graph <graph.json>
 *       [--evidence-dir <dir>] [--sbom <file>] [--provenance <file>]
 *   node scripts/assurance-graph.mjs oci-digest --tar <oci.tar>
 *   node scripts/assurance-graph.mjs provenance --container <digests.json> --out <file>
 *
 * Fail-closed throughout: missing files, empty reports, a commit mismatch,
 * differing build digests or a hash mismatch all exit non-zero. No secrets
 * are read; signing, where it happens, is keyless CI attestation (OIDC).
 */
import { existsSync, readFileSync, readdirSync, writeFileSync, mkdirSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import {
  EVIDENCE_SCHEMA,
  EXPECTED_DEFINER_COUNT,
  buildGraph,
  canonicalJson,
  countDefiners,
  graphProblems,
  sha256Hex,
  slsaProvenance,
} from "./assurance-graph-lib.mjs";

const args = process.argv.slice(2);
const command = args[0];
function values(name) {
  const out = [];
  for (let i = 1; i < args.length; i++) if (args[i] === name && args[i + 1]) out.push(args[++i]);
  return out;
}
function value(name, fallback = undefined) {
  return values(name)[0] ?? fallback;
}
function fail(message) {
  console.error(`assurance-graph: ${message}`);
  process.exit(1);
}

function fileRecord(path, displayPath = path) {
  let bytes;
  try {
    bytes = readFileSync(path);
  } catch {
    fail(`required file missing: ${path}`);
  }
  if (bytes.length === 0) fail(`required file is empty: ${path}`);
  return { path: displayPath, sha256: sha256Hex(bytes), size: bytes.length };
}

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : 1,
  )) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(path));
    else if (entry.isFile()) out.push(path);
  }
  return out;
}

function writeJson(path, data) {
  mkdirSync(dirname(resolve(path)), { recursive: true });
  writeFileSync(path, `${JSON.stringify(data, null, 2)}\n`);
}

const commit = value("--commit", process.env.GITHUB_SHA ?? "");

if (command === "evidence") {
  const kind = value("--kind") ?? fail("--kind required");
  const out = value("--out") ?? fail("--out required");
  if (!/^[0-9a-f]{40}$/.test(commit)) fail(`commit must be a full SHA (got "${commit}")`);
  // Only ever called from a step that runs on success; refuse to mint
  // evidence for anything else when the caller states a conclusion.
  const conclusion = process.env.ASSURANCE_CONCLUSION ?? "success";
  if (conclusion !== "success") fail(`refusing evidence for conclusion=${conclusion}`);

  const reports = values("--report").map((p) => fileRecord(p, basename(p)));
  const sources = values("--source").map((p) => fileRecord(p, p));
  for (const dir of values("--source-dir"))
    for (const file of walk(dir)) sources.push(fileRecord(file, file));
  sources.sort((a, b) => (a.path < b.path ? -1 : 1));
  if (reports.length === 0) fail("at least one --report is required");
  if (sources.length === 0) fail("at least one --source/--source-dir is required");

  const facts = {};
  for (const fact of values("--fact")) {
    const eq = fact.indexOf("=");
    if (eq < 1) fail(`--fact must be key=value, got ${fact}`);
    const raw = fact.slice(eq + 1);
    facts[fact.slice(0, eq)] = /^-?\d+$/.test(raw) ? Number(raw) : raw;
  }
  if (kind === "definer-586") {
    const snapshot = JSON.parse(readFileSync("db/schema.snapshot.json", "utf8"));
    facts.definerCount = countDefiners(snapshot);
    if (facts.definerCount !== EXPECTED_DEFINER_COUNT)
      fail(
        `definer count ${facts.definerCount} != ${EXPECTED_DEFINER_COUNT}; update the inventory and this gate together`,
      );
  }

  writeJson(out, {
    schema: EVIDENCE_SCHEMA,
    kind,
    commit,
    workflow: process.env.GITHUB_WORKFLOW ?? "local",
    workflowRef: process.env.GITHUB_WORKFLOW_REF ?? null,
    runId: process.env.GITHUB_RUN_ID ?? null,
    runAttempt: process.env.GITHUB_RUN_ATTEMPT ?? null,
    conclusion,
    facts,
    reports,
    sources,
  });
  console.log(
    `evidence ${kind} @ ${commit}: ${reports.length} report(s), ${sources.length} source(s)`,
  );
} else if (command === "provenance") {
  const container = JSON.parse(
    readFileSync(value("--container") ?? fail("--container required"), "utf8"),
  );
  const statement = slsaProvenance({
    commit: container.commit,
    imageName: container.image,
    imageDigest: container.digest,
    workflowRef: process.env.GITHUB_WORKFLOW_REF ?? "local",
    runId: process.env.GITHUB_RUN_ID ?? null,
    sourceDateEpoch: container.sourceDateEpoch,
  });
  writeJson(value("--out") ?? fail("--out required"), statement);
  console.log(
    `SLSA provenance statement for ${container.image}@${container.digest} (unsigned; keyless attestation on main)`,
  );
} else if (command === "build") {
  const container = JSON.parse(
    readFileSync(value("--container") ?? fail("--container required"), "utf8"),
  );
  const sbomPath = value("--sbom") ?? fail("--sbom required");
  const sbomJson = JSON.parse(readFileSync(sbomPath, "utf8"));
  const provenancePath = value("--provenance") ?? fail("--provenance required");
  const provenanceJson = JSON.parse(readFileSync(provenancePath, "utf8"));
  const evidenceDir = value("--evidence-dir") ?? fail("--evidence-dir required");
  const evidence = walk(evidenceDir)
    .filter((f) => basename(f) === "evidence.json")
    .map((f) => JSON.parse(readFileSync(f, "utf8")));
  if (evidence.length === 0) fail(`no evidence.json found under ${evidenceDir}`);

  let graph;
  try {
    graph = buildGraph({
      commit: container.commit,
      sourceDateEpoch: container.sourceDateEpoch,
      image: {
        name: container.image,
        digest: container.digest,
        buildDigests: container.buildDigests,
        tarSha256: container.tarSha256,
        platform: container.platform,
        baseImages: container.baseImages,
      },
      sbom: {
        ...fileRecord(sbomPath, basename(sbomPath)),
        format: sbomJson.bomFormat,
        specVersion: sbomJson.specVersion,
      },
      provenance: {
        ...fileRecord(provenancePath, basename(provenancePath)),
        predicateType: provenanceJson.predicateType,
        attested: container.attested === true,
      },
      evidence,
    });
  } catch (error) {
    fail(error.message);
  }
  const out = value("--out") ?? fail("--out required");
  writeJson(out, graph);
  console.log(`assurance graph root ${graph.root}`);
  console.log(`commit ${graph.commit} image ${graph.imageDigest}`);
} else if (command === "verify") {
  const graphPath = value("--graph") ?? fail("--graph required");
  const graph = JSON.parse(readFileSync(graphPath, "utf8"));
  const problems = graphProblems(graph);

  // Re-hash every file the graph binds, when the caller provides them:
  // SBOM + provenance by path, evidence reports from the artifact tree,
  // and evidence sources from this checkout (same commit).
  const nodeById = new Map((graph.nodes ?? []).map((n) => [n.id, n]));
  for (const [flag, id] of [
    ["--sbom", "sbom"],
    ["--provenance", "provenance"],
  ]) {
    const path = value(flag);
    if (!path) continue;
    const record = fileRecord(path, basename(path));
    const node = nodeById.get(id);
    if (!node || node.sha256 !== record.sha256 || node.size !== record.size)
      problems.push(`${id} file hash mismatch: ${path}`);
  }
  const evidenceDir = value("--evidence-dir");
  if (evidenceDir) {
    const files = walk(evidenceDir);
    // Reports live beside their own evidence.json (summary.txt exists in
    // three kinds; never match a report against another kind's artifact).
    const evidenceByKind = new Map();
    for (const f of files.filter((x) => basename(x) === "evidence.json")) {
      const ev = JSON.parse(readFileSync(f, "utf8"));
      evidenceByKind.set(ev.kind, { record: ev, dir: dirname(f) });
    }
    for (const node of graph.nodes ?? []) {
      if (node.type !== "evidence") continue;
      const own = evidenceByKind.get(node.kind);
      for (const report of node.reports) {
        const path = own ? join(own.dir, report.path) : null;
        if (!path || !existsSync(path))
          problems.push(`${node.kind}: report missing from artifacts: ${report.path}`);
        else if (fileRecord(path, report.path).sha256 !== report.sha256)
          problems.push(`${node.kind}: report hash mismatch: ${report.path}`);
      }
      for (const source of node.sources) {
        if (!existsSync(source.path)) {
          problems.push(`${node.kind}: source missing in checkout: ${source.path}`);
          continue;
        }
        const record = fileRecord(source.path, source.path);
        if (record.sha256 !== source.sha256)
          problems.push(`${node.kind}: source hash mismatch: ${source.path}`);
      }
      // The evidence record itself must hash to the value sealed in the graph.
      const evidenceFile = evidenceByKind.get(node.kind)?.record;
      if (!evidenceFile) problems.push(`${node.kind}: evidence.json missing from artifacts`);
      else if (sha256Hex(canonicalJson(evidenceFile)) !== node.evidenceSha256)
        problems.push(`${node.kind}: evidence record hash mismatch`);
    }
  }
  if (problems.length > 0) fail(`verification failed:\n- ${problems.join("\n- ")}`);
  console.log(
    `assurance graph verified: root ${graph.root} commit ${graph.commit} image ${graph.imageDigest}`,
  );
} else if (command === "oci-digest") {
  // Print {"digest": manifest digest, "configDigest": ...} from an OCI tar
  // without extracting it: read index.json, then the manifest blob.
  const tarPath = value("--tar") ?? fail("--tar required");
  const tar = readFileSync(tarPath);
  const entries = new Map();
  for (let offset = 0; offset + 512 <= tar.length;) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const name = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const prefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const size = parseInt(header.subarray(124, 136).toString("utf8").trim() || "0", 8);
    const dataStart = offset + 512;
    entries.set(prefix ? `${prefix}/${name}` : name, tar.subarray(dataStart, dataStart + size));
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  const index = JSON.parse(
    (entries.get("index.json") ?? fail("index.json missing in OCI tar")).toString("utf8"),
  );
  const manifestDigest = index.manifests?.[0]?.digest ?? fail("no manifest in OCI index");
  const manifest = JSON.parse(
    (
      entries.get(`blobs/sha256/${manifestDigest.replace("sha256:", "")}`) ??
      fail("manifest blob missing")
    ).toString("utf8"),
  );
  console.log(
    JSON.stringify({ digest: manifestDigest, configDigest: manifest.config?.digest ?? null }),
  );
} else {
  fail(`unknown command "${command ?? ""}" (evidence|build|verify|provenance|oci-digest)`);
}
