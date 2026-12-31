#!/usr/bin/env python3
"""in-toto Statement + SLSA Provenance v1 predicate (unsigned,
v0-software). Generate + verify; tampered subject must fail."""
import hashlib, json, sys, pathlib
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def build(subject, materials):
    return {
      "_type": "https://in-toto.io/Statement/v1",
      "subject": [{"name": pathlib.Path(subject).name,
                   "digest": {"sha256": sha(subject)}}],
      "predicateType": "https://slsa.dev/provenance/v1",
      "predicate": {
        "buildDefinition": {
          "buildType": "https://rout.be/track2b/repro-build/v0-software",
          "externalParameters": {"attribution": "ROUT / Delplanche",
                                 "hardware_claim": False,
                                 "signing": "v0-software"},
          "resolvedDependencies": [
            {"uri": f"file:{pathlib.Path(m).name}",
             "digest": {"sha256": sha(m)}} for m in materials]},
        "runDetails": {"builder": {"id": "https://rout.be/track2b/builder/v0-software"}}}}
def verify(stmt, subject):
    assert stmt["_type"] == "https://in-toto.io/Statement/v1"
    assert stmt["predicateType"] == "https://slsa.dev/provenance/v1"
    assert stmt["subject"][0]["digest"]["sha256"] == sha(subject), "subject digest mismatch"
    assert stmt["predicate"]["buildDefinition"]["externalParameters"]["hardware_claim"] is False
    assert stmt["predicate"]["runDetails"]["builder"]["id"].endswith("v0-software")
if __name__ == "__main__":
    cmd, subject, out = sys.argv[1], sys.argv[2], sys.argv[3]
    if cmd == "generate":
        stmt = build(subject, sys.argv[4:])
        pathlib.Path(out).write_text(json.dumps(stmt, indent=1, sort_keys=True))
        print(f"provenance generated subject_sha256={stmt['subject'][0]['digest']['sha256']}")
    else:
        stmt = json.load(open(out)); verify(stmt, subject)
        print("provenance verify PASS (SLSA v1 predicate, v0-software unsigned)")
        tampered = json.loads(json.dumps(stmt))
        tampered["subject"][0]["digest"]["sha256"] = "0" * 64
        try:
            verify(tampered, subject); print("FAIL tamper accepted", file=sys.stderr); sys.exit(1)
        except AssertionError:
            print("provenance tamper negative rejected OK")
