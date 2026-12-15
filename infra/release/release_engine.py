#!/usr/bin/env python3
"""ROUT Vercel-exit release engine: manifest, SLSA provenance, canary.

Prepare-only, fail-closed, no network, no secrets, stdlib only.

This is the missing binding layer between pieces that already exist:

- reproducible double build + CycloneDX SBOM + keyless Cosign/SLSA
  attestation (``.github/workflows/assurance.yml``, ``containers.yml``);
- the C2SP tlog + external witness quorum gate that refuses node
  start (``scripts/attestation-gate.ts``, ``infra/witness/``);
- the dm-verity root hash in the signed release set
  (``infra/host/dm-verity/``) and the Landlock/seccomp profiles
  (``infra/host/kernel-sandbox/policy.json``);
- the Envoy blue/green edge variant (``infra/edge/envoy.yaml``) with
  filesystem RDS, so a weight flip is an atomic file rename, not a
  proxy restart;
- ``rout-verify`` (external verdict) and the compliance gate
  (header/TLS invariants) as promotion gates.

What this module adds, and only this:

1. A canonical release manifest binding *both* components
   (``rout-app`` and ``rout-admin`` as separate images, separate
   dm-verity roots, disjoint secret-name sets and disjoint runtime
   socket directories) to one commit, one SLSA provenance statement,
   one SBOM per component, the edge config hashes and the tlog
   witness requirement. Any drift, sharing or placeholder fails.
2. SLSA provenance v1 (in-toto) generation and verification for that
   manifest: subjects are the component digests, the builder identity
   is pinned, materials bind the exact commit.
3. A canary state machine (0/1/5/25/50/100 percent green) whose
   promotion decision is a pure function of gate evidence
   (rout-verify verdict, compliance failures, 5xx rate, health).
   Any failed gate is an automatic rollback to the last stable
   weights; there is no "promote anyway" input. Rendering the RDS
   file and atomically renaming it is the subsecond step; Envoy
   filesystem xDS picks the rename up without a restart (the reload
   itself is a staging proof, see infra/release/README.md).

Nothing here deploys, pushes, signs with a real key, contacts
Infomaniak/Vercel/Neon or touches DNS. Signing stays keyless on main
(GitHub OIDC -> Sigstore); this engine only refuses manifests whose
declared signing identity is not the pinned one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

SCHEMA = "rout.release-manifest/v1"
BUILDER_ID = "https://github.com/Routbe/rout/.github/workflows/assurance.yml@refs/heads/main"
BUILD_TYPE = "https://rout.be/build-types/reproducible-oci/v1"
COSIGN_IDENTITY = BUILDER_ID
COSIGN_ISSUER = "https://token.actions.githubusercontent.com"
TLOG_ORIGIN = "rout.be/log"
COMPONENTS = ("rout-app", "rout-admin")
# Names that must never appear in the admin component, by binding rule
# (vault KEK stays strictly out of the admin edge). Checked by name
# only; values never enter this tool.
ADMIN_FORBIDDEN_SECRETS = frozenset({
    "ROUT_VAULT_KEK",
    "PSP_ENCRYPTION_KEY",
    "ROUT_KEK_PROVIDER",
    "OPENBAO_ADDR",
    "OPENBAO_ROLE_ID",
    "OPENBAO_SECRET_ID",
})
# Names both components legitimately carry with *different* values and
# different database roles (scripts/release-config.ts is the Vercel-era
# form of the same rule). Any other shared name is refused: separation
# is by value, role, socket directory and image, and a name outside
# this list appearing on both sides is how a copied env file starts.
SHARED_NAME_ALLOWLIST = frozenset({
    "APP_MODE", "BETTER_AUTH_SECRET", "BETTER_AUTH_URL",
    "DATABASE_URL", "PUBLIC_ORIGIN",
})
CANARY_STEPS = (0, 1, 5, 25, 50, 100)
# Promotion thresholds. A gate that is missing is a failed gate.
MAX_5XX_RATE = 0.001          # 0.1% of canary requests
MIN_CANARY_REQUESTS = 200     # below this, evidence is too thin: hold
MAX_P99_MS = 2000
ROLLBACK_BUDGET_MS = 1000     # decide + render + atomic rename

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_SECRET_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")


class ReleaseError(ValueError):
    """Any manifest/canary refusal. Always fail-closed."""


def canonical_json(doc: object) -> bytes:
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise ReleaseError(msg)


def _check_hex64(value: object, field: str) -> str:
    _need(isinstance(value, str) and bool(_HEX64.match(value)),
          f"{field} must be 64 lowercase hex")
    _need(value != "0" * 64, f"{field} is the zero placeholder")
    return value  # type: ignore[return-value]


def validate_manifest(m: dict) -> dict:
    """Validate a release manifest; return it unchanged or raise."""
    _need(isinstance(m, dict), "manifest must be an object")
    _need(m.get("schema") == SCHEMA, f"schema must be {SCHEMA}")
    _need(bool(_COMMIT.match(str(m.get("commit", "")))),
          "commit must be a full 40-hex SHA")
    _need(m.get("commit") != "0" * 40, "commit is the zero placeholder")
    version = m.get("version")
    _need(isinstance(version, str) and bool(version.strip()),
          "version must be a non-empty string")

    comps = m.get("components")
    _need(isinstance(comps, dict) and set(comps) == set(COMPONENTS),
          f"components must be exactly {COMPONENTS}")
    digests, roots, secret_sets, runtime_dirs = [], [], [], []
    for name in COMPONENTS:
        c = comps[name]
        _need(isinstance(c, dict), f"{name} must be an object")
        _need(bool(_DIGEST.match(str(c.get("digest", "")))),
              f"{name}.digest must be sha256:<64 hex>")
        _need(c["digest"] != "sha256:" + "0" * 64,
              f"{name}.digest is the zero placeholder")
        # Reproducibility: two independent clean builds, same digest.
        builds = c.get("build_digests")
        _need(isinstance(builds, list) and len(builds) == 2
              and builds[0] == builds[1] == c["digest"],
              f"{name} needs two identical build digests equal to digest")
        _check_hex64(c.get("sbom_sha256"), f"{name}.sbom_sha256")
        _check_hex64(c.get("dm_verity_root_hash"),
                     f"{name}.dm_verity_root_hash")
        _need(c.get("platform") == "linux/amd64",
              f"{name}.platform must be linux/amd64")
        names = c.get("secret_names")
        _need(isinstance(names, list) and bool(names)
              and len(names) == len(set(names))
              and all(isinstance(n, str) and _SECRET_NAME.match(n)
                      for n in names),
              f"{name}.secret_names must be unique UPPER_SNAKE names")
        runtime = c.get("runtime_dir")
        _need(isinstance(runtime, str)
              and runtime.startswith("/run/rout-")
              and runtime != "/run/rout",
              f"{name}.runtime_dir must be its own /run/rout-* directory")
        digests.append(c["digest"])
        roots.append(c["dm_verity_root_hash"])
        secret_sets.append(set(names))
        runtime_dirs.append(runtime)
    # Separation: app and admin share no image, no root, no secret
    # name, no runtime/socket directory. Sharing any of these is the
    # exact failure the split exists to prevent.
    _need(len(set(digests)) == 2, "rout-app and rout-admin share an image digest")
    _need(len(set(roots)) == 2, "rout-app and rout-admin share a dm-verity root")
    shared = secret_sets[0] & secret_sets[1]
    _need(shared <= SHARED_NAME_ALLOWLIST,
          f"app/admin share non-allowlisted secret names: "
          f"{sorted(shared - SHARED_NAME_ALLOWLIST)}")
    roles = [comps[n].get("db_role") for n in COMPONENTS]
    _need(roles == ["rout_app", "rout_admin"],
          f"db_role must be rout_app/rout_admin, got {roles}")
    _need(len(set(runtime_dirs)) == 2,
          "rout-app and rout-admin share a runtime/socket directory")
    admin_secrets = set(comps["rout-admin"]["secret_names"])
    leaked = admin_secrets & ADMIN_FORBIDDEN_SECRETS
    _need(not leaked, f"admin component carries forbidden names: {sorted(leaked)}")

    edge = m.get("edge")
    _need(isinstance(edge, dict), "edge must be an object")
    for field in ("caddyfile_sha256", "envoy_sha256"):
        _check_hex64(edge.get(field), f"edge.{field}")
    _need(edge.get("canary_steps") == list(CANARY_STEPS),
          f"edge.canary_steps must be {list(CANARY_STEPS)}")

    signing = m.get("signing")
    _need(isinstance(signing, dict), "signing must be an object")
    _need(signing.get("cosign_identity") == COSIGN_IDENTITY,
          "signing.cosign_identity is not the pinned main-branch identity")
    _need(signing.get("cosign_issuer") == COSIGN_ISSUER,
          "signing.cosign_issuer is not the pinned GitHub OIDC issuer")
    _need(signing.get("keyless") is True,
          "signing must be keyless; a stored signing key is refused")

    tlog = m.get("tlog")
    _need(isinstance(tlog, dict), "tlog must be an object")
    _need(tlog.get("origin") == TLOG_ORIGIN, f"tlog.origin must be {TLOG_ORIGIN}")
    quorum = tlog.get("witness_quorum")
    _need(isinstance(quorum, int) and quorum >= 2,
          "tlog.witness_quorum must be >= 2 for a release (2-of-3 target)")
    age = tlog.get("max_cosignature_age_seconds")
    _need(isinstance(age, int) and 0 < age <= 3600,
          "tlog.max_cosignature_age_seconds must be in (0, 3600]")
    leaf = tlog.get("leaf_index")
    _need(leaf is None or (isinstance(leaf, int) and leaf >= 0),
          "tlog.leaf_index must be null (pre-anchor) or a non-negative int")
    return m


def manifest_digest(m: dict) -> str:
    return sha256_hex(canonical_json(validate_manifest(m)))


def slsa_provenance(m: dict) -> dict:
    """SLSA provenance v1 statement (in-toto) for a valid manifest."""
    validate_manifest(m)
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": name,
             "digest": {"sha256": m["components"][name]["digest"][7:]}}
            for name in COMPONENTS
        ] + [{"name": "rout-release-manifest",
              "digest": {"sha256": manifest_digest(m)}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {"commit": m["commit"],
                                       "version": m["version"]},
                "resolvedDependencies": [
                    {"uri": "git+https://github.com/Routbe/rout",
                     "digest": {"gitCommit": m["commit"]}},
                    {"uri": "rout:edge/caddyfile",
                     "digest": {"sha256": m["edge"]["caddyfile_sha256"]}},
                    {"uri": "rout:edge/envoy",
                     "digest": {"sha256": m["edge"]["envoy_sha256"]}},
                ] + [
                    {"uri": f"rout:sbom/{name}",
                     "digest": {"sha256":
                                m["components"][name]["sbom_sha256"]}}
                    for name in COMPONENTS
                ],
            },
            "runDetails": {
                "builder": {"id": BUILDER_ID},
                "metadata": {"invocationId": m["commit"]},
            },
        },
    }


def verify_provenance(m: dict, stmt: dict) -> None:
    """Refuse provenance that does not bind exactly this manifest."""
    expected = slsa_provenance(m)
    _need(stmt == expected,
          "provenance does not match the manifest (subject, builder, "
          "materials or commit drift)")


# --- Canary ------------------------------------------------------------

def decide(current_green_pct: int, evidence: dict) -> dict:
    """Pure promotion decision. Returns promote/hold/rollback.

    Evidence keys (all required; missing = failed gate):
      rout_verify_verdict: "pass" | anything else
      compliance_failures: int (must be 0)
      health_ok: bool (green /api/health/ready + /api/healthz)
      canary_requests: int, canary_5xx: int, p99_ms: number
    Rollback always targets 0% green (last stable blue), never a
    partial step, and needs no operator input.
    """
    _need(current_green_pct in CANARY_STEPS,
          f"current weight {current_green_pct} is not a canary step")
    _need(isinstance(evidence, dict), "evidence must be an object")
    reasons: list[str] = []
    if evidence.get("rout_verify_verdict") != "pass":
        reasons.append("rout-verify verdict is not pass")
    if evidence.get("compliance_failures") != 0:
        reasons.append("compliance gate has failures")
    if evidence.get("health_ok") is not True:
        reasons.append("green health check failed")
    req = evidence.get("canary_requests")
    err = evidence.get("canary_5xx")
    p99 = evidence.get("p99_ms")
    if not (isinstance(req, int) and isinstance(err, int)
            and 0 <= err <= req):
        reasons.append("canary request/error counts missing or invalid")
        req = err = 0
    if not (isinstance(p99, (int, float)) and p99 >= 0):
        reasons.append("p99 latency missing or invalid")
    elif p99 > MAX_P99_MS:
        reasons.append(f"p99 {p99}ms exceeds {MAX_P99_MS}ms")
    if req and err / req > MAX_5XX_RATE:
        reasons.append(f"5xx rate {err}/{req} exceeds {MAX_5XX_RATE}")
    if reasons:
        return {"action": "rollback", "from_green_pct": current_green_pct,
                "to_green_pct": 0, "reasons": reasons}
    if current_green_pct == 100:
        return {"action": "hold", "from_green_pct": 100,
                "to_green_pct": 100, "reasons": ["already at 100% green"]}
    if req < MIN_CANARY_REQUESTS and current_green_pct > 0:
        return {"action": "hold", "from_green_pct": current_green_pct,
                "to_green_pct": current_green_pct,
                "reasons": [f"only {req} canary requests "
                            f"(< {MIN_CANARY_REQUESTS}); evidence too thin"]}
    nxt = CANARY_STEPS[CANARY_STEPS.index(current_green_pct) + 1]
    return {"action": "promote", "from_green_pct": current_green_pct,
            "to_green_pct": nxt, "reasons": ["all gates pass"]}


def render_rds(green_pct: int) -> dict:
    """Envoy RDS (filesystem xDS) for app + admin blue/green weights.

    Public and admin are separate route configurations on separate
    listeners; the admin weights can never receive public traffic
    because no public route names an admin cluster (and vice versa).
    """
    _need(green_pct in CANARY_STEPS, f"weight {green_pct} is not a step")
    blue = 100 - green_pct

    def weighted(prefix: str) -> dict:
        return {"weighted_clusters": {
            "total_weight": 100,
            "clusters": [
                {"name": f"{prefix}_blue", "weight": blue},
                {"name": f"{prefix}_green", "weight": green_pct},
            ]}}

    # Header stripping is a Route field in Envoy (HCM has no
    # request_headers_to_remove; real validate rejects it there).
    # Public also strips spoofed admin-identity headers; admin
    # strips forwarding headers (XFCC is set by Envoy itself).
    strip = {
        "app": ["x-forwarded-for", "x-real-ip", "cf-connecting-ip",
                "x-vercel-forwarded-for", "x-admin-client-subject",
                "x-admin-client-serial"],
        "rout_admin": ["x-forwarded-for", "x-real-ip",
                       "cf-connecting-ip", "x-vercel-forwarded-for"],
    }

    def route_config(name: str, domains: list[str], prefix: str,
                     blocked: list[str]) -> dict:
        routes = [{"match": {"prefix": p},
                   "request_headers_to_remove": strip[prefix],
                   "direct_response": {"status": 404}} for p in blocked]
        routes.append({"match": {"prefix": "/"},
                       "request_headers_to_remove": strip[prefix],
                       "route": {**weighted(prefix),
                                 "timeout": "30s",
                                 "retry_policy": {
                                     "retry_on": "connect-failure,reset",
                                     "num_retries": 2,
                                     "retry_host_predicate": [
                                         {"name": "envoy.retry_host_predicates"
                                                  ".previous_hosts"}],
                                 }}})
        # Filesystem xDS resources are Any-packed: @type required
        # (real Envoy rejects the file without it).
        return {"@type": "type.googleapis.com/envoy.config.route.v3"
                         ".RouteConfiguration",
                "name": name, "virtual_hosts": [
            {"name": name, "domains": domains, "routes": routes}]}

    return {"resources": [
        route_config("public_routes",
                     ["rout.be", "www.rout.be", "edge.rout.be"], "app",
                     ["/admin", "/api/admin", "/api/internal"]),
        route_config("admin_routes", ["rout.dlp.li"], "rout_admin",
                     ["/api/internal"]),
    ]}


def atomic_write(path: Path, data: bytes) -> float:
    """Write via tmp+fsync+rename+dir-fsync; return elapsed ms.

    The rename is the atomic weight flip Envoy's filesystem xDS
    observes; a crash mid-write leaves the previous file intact.
    """
    start = time.monotonic()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                               prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(str(path.parent), os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return (time.monotonic() - start) * 1000


def apply_decision(current_green_pct: int, evidence: dict,
                   rds_path: Path) -> dict:
    """Decide + render + atomically flip; prove the subsecond budget."""
    start = time.monotonic()
    decision = decide(current_green_pct, evidence)
    atomic_write(rds_path, canonical_json(render_rds(decision["to_green_pct"])))
    elapsed_ms = (time.monotonic() - start) * 1000
    decision["elapsed_ms"] = round(elapsed_ms, 3)
    decision["within_rollback_budget"] = elapsed_ms < ROLLBACK_BUDGET_MS
    if decision["action"] == "rollback":
        _need(decision["within_rollback_budget"],
              f"rollback flip took {elapsed_ms:.1f}ms "
              f"(>= {ROLLBACK_BUDGET_MS}ms budget)")
    return decision


# --- CLI ---------------------------------------------------------------

def _load(path: str) -> dict:
    return json.loads(Path(path).read_text())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("verify-manifest", "provenance", "manifest-digest"):
        p = sub.add_parser(name)
        p.add_argument("--manifest", required=True)
    p = sub.add_parser("verify-provenance")
    p.add_argument("--manifest", required=True)
    p.add_argument("--provenance", required=True)
    p = sub.add_parser("render-rds")
    p.add_argument("--green-pct", type=int, required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("decide")
    p.add_argument("--current-green-pct", type=int, required=True)
    p.add_argument("--evidence", required=True)
    p.add_argument("--rds-out", required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "verify-manifest":
            m = validate_manifest(_load(args.manifest))
            print(f"PASS manifest {m['version']} commit {m['commit'][:12]} "
                  f"digest {manifest_digest(m)}")
        elif args.cmd == "manifest-digest":
            print(manifest_digest(_load(args.manifest)))
        elif args.cmd == "provenance":
            sys.stdout.write(canonical_json(
                slsa_provenance(_load(args.manifest))).decode())
        elif args.cmd == "verify-provenance":
            verify_provenance(_load(args.manifest), _load(args.provenance))
            print("PASS provenance binds manifest, builder and commit")
        elif args.cmd == "render-rds":
            ms = atomic_write(Path(args.out),
                              canonical_json(render_rds(args.green_pct)))
            print(f"PASS rds green={args.green_pct}% written in {ms:.1f}ms")
        elif args.cmd == "decide":
            result = apply_decision(args.current_green_pct,
                                    _load(args.evidence), Path(args.rds_out))
            print(json.dumps(result, sort_keys=True))
    except (ReleaseError, OSError, json.JSONDecodeError) as exc:
        print(f"FAIL release-engine: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
