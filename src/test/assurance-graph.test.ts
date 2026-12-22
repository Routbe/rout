// @vitest-environment node
/**
 * Fail-closed Assurance Graph: a graph may only exist when both clean
 * container builds agree bit-for-bit, the SBOM is CycloneDX, the SLSA
 * provenance subject is the image digest, and every required evidence
 * kind (TLA+ x2, Tamarin, PG18 replay, 603 definers, Chromium) is present
 * exactly once, successful and bound to the same commit. Tampering with
 * any node or the root must be detected.
 */
import {
  REQUIRED_EVIDENCE_KINDS,
  buildGraph,
  canonicalJson,
  countDefiners,
  graphProblems,
  sha256Hex,
  slsaProvenance,
} from "../../scripts/assurance-graph-lib.mjs";
import { describe, expect, it } from "vitest";

const COMMIT = "0834ec5cd078759732b65c84995dd0be7c43908b";
const DIGEST = `sha256:${"a".repeat(64)}`;
const TAR = "b".repeat(64);
const file = (path: string) => ({ path, sha256: sha256Hex(path), size: path.length + 10 });

function evidence(kind: string, overrides: Record<string, unknown> = {}) {
  return {
    schema: "rout.assurance-evidence/v1",
    kind,
    commit: COMMIT,
    workflow: `wf-${kind}`,
    runId: "123",
    runAttempt: "1",
    conclusion: "success",
    facts: kind === "definer-603" ? { definerCount: 603 } : {},
    reports: [file(`${kind}-report.txt`)],
    sources: [file(`formal/${kind}.tla`)],
    ...overrides,
  };
}

function input(overrides: Record<string, unknown> = {}) {
  return {
    commit: COMMIT,
    sourceDateEpoch: 1797210306,
    image: {
      name: "rout-app",
      digest: DIGEST,
      buildDigests: [DIGEST, DIGEST],
      tarSha256: [TAR, TAR],
      platform: "linux/amd64",
      baseImages: ["oven/bun:1.3.3-slim@sha256:" + "c".repeat(64)],
    },
    sbom: { ...file("sbom.cyclonedx.json"), format: "CycloneDX", specVersion: "1.6" },
    provenance: {
      ...file("provenance.json"),
      predicateType: "https://slsa.dev/provenance/v1",
      attested: false,
    },
    evidence: REQUIRED_EVIDENCE_KINDS.map((kind: string) => evidence(kind)),
    ...overrides,
  };
}

describe("assurance graph construction (fail-closed)", () => {
  it("builds a complete graph and verifies it", () => {
    const graph = buildGraph(input());
    expect(graph.commit).toBe(COMMIT);
    expect(graph.imageDigest).toBe(DIGEST);
    expect(graph.nodes).toHaveLength(4 + REQUIRED_EVIDENCE_KINDS.length);
    expect(graphProblems(graph)).toEqual([]);
    // Deterministic: same input, same root.
    expect(buildGraph(input()).root).toBe(graph.root);
  });

  it("refuses differing build digests or OCI tar bytes", () => {
    const other = `sha256:${"d".repeat(64)}`;
    expect(() =>
      buildGraph(input({ image: { ...input().image, buildDigests: [DIGEST, other] } })),
    ).toThrow(/reproducibility failure/);
    expect(() =>
      buildGraph(input({ image: { ...input().image, tarSha256: [TAR, "e".repeat(64)] } })),
    ).toThrow(/OCI tar bytes differ/);
  });

  it("refuses missing, duplicate, failed or foreign-commit evidence", () => {
    const all = REQUIRED_EVIDENCE_KINDS.map((kind: string) => evidence(kind));
    expect(() => buildGraph(input({ evidence: all.slice(1) }))).toThrow(
      /missing required evidence/,
    );
    expect(() => buildGraph(input({ evidence: [...all, evidence(all[0].kind)] }))).toThrow(
      /duplicate evidence kind/,
    );
    const failed = all.map((ev: never) =>
      (ev as { kind: string }).kind === "tamarin-fapi2"
        ? evidence("tamarin-fapi2", { conclusion: "failure" })
        : ev,
    );
    expect(() => buildGraph(input({ evidence: failed }))).toThrow(/conclusion must be success/);
    const foreign = all.map((ev: never) =>
      (ev as { kind: string }).kind === "pg18-replay"
        ? evidence("pg18-replay", { commit: "0".repeat(40) })
        : ev,
    );
    expect(() => buildGraph(input({ evidence: foreign }))).toThrow(/!= graph commit/);
  });

  it("refuses a definer count other than 603 and a non-CycloneDX SBOM", () => {
    const all = REQUIRED_EVIDENCE_KINDS.map((kind: string) =>
      kind === "definer-603" ? evidence(kind, { facts: { definerCount: 586 } }) : evidence(kind),
    );
    expect(() => buildGraph(input({ evidence: all }))).toThrow(/definerCount must be 603/);
    expect(() =>
      buildGraph(input({ sbom: { ...file("sbom.json"), format: "SPDX", specVersion: "2.3" } })),
    ).toThrow(/CycloneDX/);
  });

  it("detects tampering with a node, the root, or the evidence binding", () => {
    const graph = buildGraph(input());
    const tamperedNode = structuredClone(graph);
    tamperedNode.nodes.find((n: { id: string }) => n.id === "image").digest =
      `sha256:${"f".repeat(64)}`;
    expect(graphProblems(tamperedNode).join(" ")).toMatch(/node hash mismatch: image/);

    const tamperedRoot = structuredClone(graph);
    tamperedRoot.root = "0".repeat(64);
    expect(graphProblems(tamperedRoot).join(" ")).toMatch(/root hash mismatch/);

    const dropped = structuredClone(graph);
    dropped.nodes = dropped.nodes.filter(
      (n: { id: string }) => n.id !== "evidence:chromium-auth-e2e",
    );
    expect(graphProblems(dropped).join(" ")).toMatch(/missing node: evidence:chromium-auth-e2e/);
  });
});

describe("assurance helpers", () => {
  it("canonicalJson is key-order independent", () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe(
      canonicalJson({ a: { c: 3, d: 2 }, b: 1 }),
    );
  });

  it("countDefiners counts only SECURITY DEFINER functions", () => {
    expect(
      countDefiners({
        functions: [
          { def: "CREATE FUNCTION f() SECURITY DEFINER" },
          { def: "create function g() security  definer" },
          { def: "CREATE FUNCTION h() SECURITY INVOKER" },
        ],
      }),
    ).toBe(2);
  });

  it("SLSA provenance binds subject digest to the git commit, unsigned", () => {
    const statement = slsaProvenance({
      commit: COMMIT,
      imageName: "rout-app",
      imageDigest: DIGEST,
      workflowRef: "Routbe/rout/.github/workflows/assurance.yml@refs/heads/main",
      runId: "42",
      sourceDateEpoch: 1797210306,
    });
    expect(statement.predicateType).toBe("https://slsa.dev/provenance/v1");
    expect(statement.subject[0].digest.sha256).toBe("a".repeat(64));
    expect(statement.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit).toBe(
      COMMIT,
    );
    expect(JSON.stringify(statement)).not.toMatch(/private|secret|BEGIN/);
  });
});
