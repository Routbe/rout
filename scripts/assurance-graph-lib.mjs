// Pure Assurance Graph logic (no I/O): canonical JSON, hashing, evidence
// validation and graph construction/verification. The CLI in
// scripts/assurance-graph.mjs does the file I/O; tests live in
// src/test/assurance-graph.test.ts. Plain .mjs so every CI job (including
// the TLA+/Tamarin jobs without Bun) can run it with the runner's Node.
//
// Fail-closed contract: a graph is only valid when every required evidence
// kind is present exactly once, every evidence record is bound to the same
// commit SHA with conclusion "success", the two independent container
// builds produced the identical digest, the SBOM is CycloneDX, and every
// node hash plus the graph root hash recompute exactly. Anything missing,
// duplicated, malformed or mismatched is an error, never a warning.
import { createHash } from "node:crypto";

export const GRAPH_SCHEMA = "rout.assurance-graph/v1";
export const EVIDENCE_SCHEMA = "rout.assurance-evidence/v1";

/** Evidence kinds a complete graph must contain, exactly once each. */
export const REQUIRED_EVIDENCE_KINDS = [
  "tla-recovery-v4",
  "tla-mail-6a",
  "tamarin-fapi2",
  "pg18-replay",
  "definer-587",
  "chromium-auth-e2e",
];

/** The definer inventory size this graph asserts (see definer-inventory.md). */
export const EXPECTED_DEFINER_COUNT = 587;

const SHA40 = /^[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;

export function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

/** Deterministic JSON: object keys sorted by code point, no whitespace. */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

export function nodeHash(node) {
  const { hash: _ignored, ...rest } = node;
  return sha256Hex(canonicalJson(rest));
}

function isFileRecord(f) {
  return (
    f !== null &&
    typeof f === "object" &&
    typeof f.path === "string" &&
    f.path.length > 0 &&
    !f.path.startsWith("/") &&
    !f.path.split("/").includes("..") &&
    SHA256.test(f.sha256 ?? "") &&
    Number.isInteger(f.size) &&
    f.size > 0
  );
}

/**
 * Validate one evidence record against the commit it must be bound to.
 * Returns a list of problems (empty = valid).
 */
export function evidenceProblems(ev, commit) {
  const problems = [];
  if (ev === null || typeof ev !== "object") return ["evidence is not an object"];
  if (ev.schema !== EVIDENCE_SCHEMA) problems.push(`schema must be ${EVIDENCE_SCHEMA}`);
  if (!REQUIRED_EVIDENCE_KINDS.includes(ev.kind))
    problems.push(`unknown evidence kind: ${ev.kind}`);
  if (!SHA40.test(ev.commit ?? "")) problems.push("commit is not a full SHA-1");
  else if (commit && ev.commit !== commit)
    problems.push(`evidence commit ${ev.commit} != graph commit ${commit}`);
  if (ev.conclusion !== "success")
    problems.push(`conclusion must be success, got ${ev.conclusion}`);
  if (typeof ev.workflow !== "string" || ev.workflow.length === 0)
    problems.push("workflow name missing");
  if (!Array.isArray(ev.reports) || ev.reports.length === 0)
    problems.push("at least one report file is required");
  else
    for (const r of ev.reports)
      if (!isFileRecord(r)) problems.push(`bad report record: ${JSON.stringify(r)}`);
  if (!Array.isArray(ev.sources) || ev.sources.length === 0)
    problems.push("at least one source file is required");
  else
    for (const s of ev.sources)
      if (!isFileRecord(s)) problems.push(`bad source record: ${JSON.stringify(s)}`);
  if (ev.kind === "definer-587") {
    const count = ev.facts?.definerCount;
    if (count !== EXPECTED_DEFINER_COUNT)
      problems.push(`definerCount must be ${EXPECTED_DEFINER_COUNT}, got ${count}`);
  }
  return problems;
}

/**
 * Build the graph. Throws on any problem (fail-closed): callers must not
 * emit a partial graph.
 *
 * input: {
 *   commit, sourceDateEpoch,
 *   image: { name, digest, buildDigests: [a, b], tarSha256: [a, b], platform, baseImages: [] },
 *   sbom: { path, sha256, size, format, specVersion },
 *   provenance: { path, sha256, size, predicateType, attested: boolean },
 *   evidence: [evidenceRecord, ...],
 * }
 */
export function buildGraph(input) {
  const problems = [];
  const { commit, image, sbom, provenance, evidence } = input ?? {};
  if (!SHA40.test(commit ?? "")) problems.push("commit is not a full SHA-1");
  if (!Number.isInteger(input?.sourceDateEpoch) || input.sourceDateEpoch <= 0)
    problems.push("sourceDateEpoch must be a positive integer (commit time)");
  if (!DIGEST.test(image?.digest ?? "")) problems.push("image digest malformed");
  const builds = image?.buildDigests ?? [];
  if (builds.length !== 2 || !builds.every((d) => DIGEST.test(d)))
    problems.push("exactly two build digests are required");
  else if (builds[0] !== builds[1])
    problems.push(`reproducibility failure: build digests differ (${builds[0]} != ${builds[1]})`);
  else if (image.digest !== builds[0]) problems.push("image digest != build digests");
  const tars = image?.tarSha256 ?? [];
  if (tars.length !== 2 || !tars.every((d) => SHA256.test(d)))
    problems.push("exactly two OCI tar SHA-256 values are required");
  else if (tars[0] !== tars[1])
    problems.push("reproducibility failure: OCI tar bytes differ between the two clean builds");
  if (!isFileRecord(sbom)) problems.push("sbom record malformed");
  else {
    if (sbom.format !== "CycloneDX")
      problems.push(`sbom format must be CycloneDX, got ${sbom.format}`);
    if (typeof sbom.specVersion !== "string" || sbom.specVersion.length === 0)
      problems.push("sbom specVersion missing");
  }
  if (!isFileRecord(provenance)) problems.push("provenance record malformed");
  else if (provenance.predicateType !== "https://slsa.dev/provenance/v1")
    problems.push(`provenance predicateType must be SLSA v1, got ${provenance.predicateType}`);

  const byKind = new Map();
  for (const ev of evidence ?? []) {
    for (const p of evidenceProblems(ev, commit)) problems.push(`${ev?.kind ?? "?"}: ${p}`);
    if (byKind.has(ev?.kind)) problems.push(`duplicate evidence kind: ${ev.kind}`);
    byKind.set(ev?.kind, ev);
  }
  for (const kind of REQUIRED_EVIDENCE_KINDS)
    if (!byKind.has(kind)) problems.push(`missing required evidence: ${kind}`);
  if (problems.length > 0) throw new Error(`assurance graph refused:\n- ${problems.join("\n- ")}`);

  const nodes = [
    { id: "commit", type: "commit", sha: commit, sourceDateEpoch: input.sourceDateEpoch },
    {
      id: "image",
      type: "container-image",
      name: image.name,
      digest: image.digest,
      platform: image.platform,
      baseImages: [...image.baseImages].sort(),
      reproducibleBuilds: builds.map((digest, i) => ({ digest, ociTarSha256: tars[i] })),
    },
    { id: "sbom", type: "cyclonedx-sbom", ...sbom, subjectDigest: image.digest },
    { id: "provenance", type: "slsa-provenance", ...provenance, subjectDigest: image.digest },
    ...REQUIRED_EVIDENCE_KINDS.map((kind) => {
      const ev = byKind.get(kind);
      return {
        id: `evidence:${kind}`,
        type: "evidence",
        kind,
        commit: ev.commit,
        workflow: ev.workflow,
        runId: ev.runId ?? null,
        runAttempt: ev.runAttempt ?? null,
        conclusion: ev.conclusion,
        facts: ev.facts ?? {},
        reports: ev.reports,
        sources: ev.sources,
        evidenceSha256: sha256Hex(canonicalJson(ev)),
      };
    }),
  ].map((node) => ({ ...node, hash: nodeHash(node) }));

  const edges = [
    { from: "commit", to: "image", relation: "built-into" },
    { from: "sbom", to: "image", relation: "describes" },
    { from: "provenance", to: "image", relation: "attests-build-of" },
    { from: "provenance", to: "commit", relation: "built-from" },
    ...REQUIRED_EVIDENCE_KINDS.map((kind) => ({
      from: `evidence:${kind}`,
      to: "commit",
      relation: "verified-at",
    })),
  ].sort((a, b) => canonicalJson(a).localeCompare(canonicalJson(b)));

  const root = sha256Hex(
    canonicalJson({
      schema: GRAPH_SCHEMA,
      commit,
      imageDigest: image.digest,
      nodeHashes: nodes.map((n) => n.hash),
    }),
  );
  return { schema: GRAPH_SCHEMA, commit, imageDigest: image.digest, nodes, edges, root };
}

/**
 * Verify a parsed graph structurally and cryptographically (node hashes,
 * root, required evidence, commit/digest binding). File re-hashing is the
 * CLI's job. Returns problems; empty = valid.
 */
export function graphProblems(graph) {
  const problems = [];
  if (graph === null || typeof graph !== "object") return ["graph is not an object"];
  if (graph.schema !== GRAPH_SCHEMA) problems.push(`schema must be ${GRAPH_SCHEMA}`);
  if (!SHA40.test(graph.commit ?? "")) problems.push("commit is not a full SHA-1");
  if (!DIGEST.test(graph.imageDigest ?? "")) problems.push("imageDigest malformed");
  const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  const byId = new Map();
  for (const node of nodes) {
    if (byId.has(node.id)) problems.push(`duplicate node id: ${node.id}`);
    byId.set(node.id, node);
    if (node.hash !== nodeHash(node)) problems.push(`node hash mismatch: ${node.id}`);
  }
  for (const id of [
    "commit",
    "image",
    "sbom",
    "provenance",
    ...REQUIRED_EVIDENCE_KINDS.map((k) => `evidence:${k}`),
  ])
    if (!byId.has(id)) problems.push(`missing node: ${id}`);
  const commitNode = byId.get("commit");
  if (commitNode && commitNode.sha !== graph.commit)
    problems.push("commit node sha != graph commit");
  const image = byId.get("image");
  if (image) {
    if (image.digest !== graph.imageDigest) problems.push("image node digest != graph imageDigest");
    const builds = image.reproducibleBuilds ?? [];
    if (builds.length !== 2) problems.push("image node must record two reproducible builds");
    else {
      if (builds[0].digest !== builds[1].digest) problems.push("recorded build digests differ");
      if (builds[0].ociTarSha256 !== builds[1].ociTarSha256)
        problems.push("recorded OCI tar hashes differ");
      if (builds[0].digest !== image.digest) problems.push("build digest != image digest");
    }
  }
  for (const id of ["sbom", "provenance"]) {
    const node = byId.get(id);
    if (node && node.subjectDigest !== graph.imageDigest)
      problems.push(`${id} subjectDigest != image digest`);
  }
  for (const kind of REQUIRED_EVIDENCE_KINDS) {
    const node = byId.get(`evidence:${kind}`);
    if (!node) continue;
    if (node.commit !== graph.commit) problems.push(`${kind}: evidence commit != graph commit`);
    if (node.conclusion !== "success") problems.push(`${kind}: conclusion is not success`);
    if (!SHA256.test(node.evidenceSha256 ?? "")) problems.push(`${kind}: evidenceSha256 malformed`);
    if (kind === "definer-587" && node.facts?.definerCount !== EXPECTED_DEFINER_COUNT)
      problems.push(`definer-587: definerCount must be ${EXPECTED_DEFINER_COUNT}`);
  }
  const expectedRoot = sha256Hex(
    canonicalJson({
      schema: GRAPH_SCHEMA,
      commit: graph.commit,
      imageDigest: graph.imageDigest,
      nodeHashes: nodes.map((n) => n.hash),
    }),
  );
  if (graph.root !== expectedRoot)
    problems.push("graph root hash mismatch (tampered or incomplete graph)");
  return problems;
}

/** Count SECURITY DEFINER functions in the committed schema snapshot. */
export function countDefiners(snapshot) {
  if (!Array.isArray(snapshot?.functions)) throw new Error("snapshot.functions missing");
  return snapshot.functions.filter((f) => /security\s+definer/i.test(f.def ?? "")).length;
}

/**
 * SLSA provenance v1 statement (in-toto) for the image. Unsigned by itself;
 * on main the same digest is attested keylessly via GitHub OIDC/Sigstore
 * (actions/attest-build-provenance). Never embed a signing secret here.
 */
export function slsaProvenance({
  commit,
  imageName,
  imageDigest,
  workflowRef,
  runId,
  sourceDateEpoch,
}) {
  return {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: imageName, digest: { sha256: imageDigest.replace(/^sha256:/, "") } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: {
        buildType: "https://github.com/actions/runner",
        externalParameters: { workflowRef, sourceDateEpoch: String(sourceDateEpoch) },
        resolvedDependencies: [
          { uri: "git+https://github.com/Routbe/rout", digest: { gitCommit: commit } },
        ],
      },
      runDetails: {
        builder: { id: "https://github.com/actions/runner/github-hosted" },
        metadata: { invocationId: runId ? String(runId) : null },
      },
    },
  };
}
