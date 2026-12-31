#!/usr/bin/env bash
# C2PA manifest sign+verify with pinned c2patool + its bundled TEST
# cert (untrusted by design: v0-software, hardware_claim=false).
set -euo pipefail
cd "$(dirname "$0")"
VERSION=0.29.1
SHA256=04f801bf0213ea0bc687a75eecf25ee91ba82d8a1e1cd54b6cfedb8fbfcb5ed3
WORK=$(mktemp -d); cd "$WORK"
curl -fsSL -o c2patool.tar.gz \
  "https://github.com/contentauth/c2patool/releases/download/v${VERSION}/v${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
echo "${SHA256}  c2patool.tar.gz" | sha256sum --check --strict -
tar xzf c2patool.tar.gz
./c2patool/c2patool --version
cp "$OLDPWD/manifest.json" manifest.json
./c2patool/c2patool c2patool/sample/image.jpg -m manifest.json -o signed.jpg -f > sign.json
./c2patool/c2patool signed.jpg > verify.json
python3 - <<'PYEOF'
import json
d = json.load(open("verify.json"))
m = list(d["manifests"].values())[0]
assert m["claim_generator_info"][0]["name"] == "ROUT Track2B v0-software"
labels = {a["label"]: a.get("data", {}) for a in m["assertions"]}
assert labels["rout.track2b"]["hardware_claim"] is False
assert labels["rout.track2b"]["signing"] == "v0-software"
vr = d["validation_results"]["activeManifest"]
success = {x["code"] for x in vr.get("success", [])}
failure = {x["code"] for x in vr.get("failure", [])}
assert "claimSignature.validated" in success, success
assert failure <= {"signingCredential.untrusted"}, failure
print(f"C2PARESULT verify=PASS success={sorted(success)} failure={sorted(failure)} "
      "(untrusted TEST cert expected, v0-software)")
PYEOF
echo "== tamper negative: flipped asset byte must fail validation"
python3 - <<'PYEOF'
data = bytearray(open("signed.jpg","rb").read())
data[len(data)//2] ^= 0xFF
open("tampered.jpg","wb").write(data)
PYEOF
./c2patool/c2patool tampered.jpg > tampered.json || true
python3 - <<'PYEOF'
import json, sys
try:
    d = json.load(open("tampered.json"))
    vr = d["validation_results"]["activeManifest"]
    failure = {x["code"] for x in vr.get("failure", [])}
except Exception:
    failure = {"unparseable"}
print(f"C2PARESULT tamper_failure={sorted(failure)}")
assert failure - {"signingCredential.untrusted"}, "tamper not detected"
print("C2PA tamper negative rejected OK")
PYEOF
echo "c2pa gate PASS (v0-software labelled, TEST cert untrusted)"
