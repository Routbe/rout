#!/usr/bin/env python3
"""Validate the Phase 6A mail IPC schemas and examples (stdlib only).

Checks, in order:
  1. Every schema parses, is strict (additionalProperties: false on every
     object schema -- no free-form fields on an IPC boundary), and every
     example validates against its schema (JSON Schema subset used by
     these schemas: type, const, enum, pattern, required, properties,
     additionalProperties, minimum/maximum, maxLength, allOf if/then).
  2. Cross-field verifier rules that JSON Schema cannot express:
     stream/pool match on IPC-D, token audience per hop, token
     exp-iat <= 120 s, destination_class == stream, token/message
     binding (message_id + sha256) on IPC-B and IPC-D.
  3. Negative examples must be rejected (pool mismatch, signer-oracle
     field).  A validator that accepts them is itself a failure.

The Rust implementation will use a real JSON Schema / CBOR-schema
validator plus cargo-fuzz on the decoders (blueprint sections 5, 10.2);
this script is the schema-freeze gate for 6A-0, not the runtime parser.
"""
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
SCHEMAS = HERE / "schemas"
EXAMPLES = HERE / "examples"

POOL_FOR_STREAM = {
    "system": {"system"},
    "identity": {"identity", "relay"},
    "public": {"public", "relay"},
}


def check_strict(node, path, errors):
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: object schema without additionalProperties:false")
        for k, v in node.items():
            check_strict(v, f"{path}.{k}", errors)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            check_strict(v, f"{path}[{i}]", errors)


def validate(inst, schema, path, errors):
    if "const" in schema and inst != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {inst!r}")
    if "enum" in schema and inst not in schema["enum"]:
        errors.append(f"{path}: {inst!r} not in enum {schema['enum']}")
    t = schema.get("type")
    types = t if isinstance(t, list) else [t] if t else []
    ok = True
    for ty in types:
        if ty == "object" and isinstance(inst, dict):
            break
        if ty == "array" and isinstance(inst, list):
            break
        if ty == "string" and isinstance(inst, str):
            break
        if ty == "integer" and isinstance(inst, int) and not isinstance(inst, bool):
            break
        if ty == "number" and isinstance(inst, (int, float)) and not isinstance(inst, bool):
            break
        if ty == "boolean" and isinstance(inst, bool):
            break
        if ty == "null" and inst is None:
            break
    else:
        if types:
            errors.append(f"{path}: expected type {types}, got {type(inst).__name__}")
            ok = False
    if not ok:
        return
    if isinstance(inst, str):
        if "pattern" in schema and not re.search(schema["pattern"], inst):
            errors.append(f"{path}: {inst!r} does not match {schema['pattern']}")
        if "maxLength" in schema and len(inst) > schema["maxLength"]:
            errors.append(f"{path}: longer than maxLength {schema['maxLength']}")
    if isinstance(inst, (int, float)) and not isinstance(inst, bool):
        if "minimum" in schema and inst < schema["minimum"]:
            errors.append(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and inst > schema["maximum"]:
            errors.append(f"{path}: above maximum {schema['maximum']}")
    if isinstance(inst, dict):
        for req in schema.get("required", []):
            if req not in inst:
                errors.append(f"{path}: missing required field {req}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for k in inst:
                if k not in props:
                    errors.append(f"{path}: additional property {k!r} not allowed")
        for k, subschema in props.items():
            if k in inst:
                validate(inst[k], subschema, f"{path}.{k}", errors)
    for sub in schema.get("allOf", []):
        if "if" in sub:
            probe = []
            validate(inst, sub["if"], path, probe)
            if not probe and "then" in sub:
                validate(inst, sub["then"], path, errors)
        else:
            validate(inst, sub, path, errors)


def cross_field(name, inst, errors):
    def token_rules(tok, want_aud, where):
        if tok.get("aud") != want_aud:
            errors.append(f"{name}.{where}: aud must be {want_aud}")
        if not (0 < tok.get("exp", 0) - tok.get("iat", 0) <= 120):
            errors.append(f"{name}.{where}: exp-iat must be in (0, 120] seconds")
        if tok.get("destination_class") != tok.get("stream"):
            errors.append(f"{name}.{where}: destination_class must equal stream")
        if tok.get("pool") not in POOL_FOR_STREAM.get(tok.get("stream"), set()):
            errors.append(f"{name}.{where}: pool not allowed for stream")
        if tok.get("message_id") != inst.get("message_id", tok.get("message_id")):
            errors.append(f"{name}.{where}: token message_id != envelope message_id")

    if name == "ipc-b-accepted-message":
        token_rules(inst["token_crypto"], "crypto", "token_crypto")
        token_rules(inst["token_kumomta"], "kumomta", "token_kumomta")
        for where in ("token_crypto", "token_kumomta"):
            if inst[where]["message_sha256"] != inst["message"]["sha256"]:
                errors.append(f"{name}.{where}: token not bound to message sha256")
            if inst[where]["stream"] != inst["routing"]["stream"]:
                errors.append(f"{name}.{where}: token stream != routing stream")
    if name == "ipc-d-delivery":
        if inst["pool"] not in POOL_FOR_STREAM.get(inst["stream"], set()):
            errors.append(f"{name}: stream/pool mismatch {inst['stream']}->{inst['pool']}")
        if inst["bounce_class"] != inst["stream"]:
            errors.append(f"{name}: bounce_class must equal stream")
        token_rules(inst["token_kumomta"], "kumomta", "token_kumomta")
        tok = inst["token_kumomta"]
        if tok["message_sha256"] != inst["message"]["sha256"]:
            errors.append(f"{name}: token not bound to message sha256")
        if tok["stream"] != inst["stream"] or tok["pool"] != inst["pool"]:
            errors.append(f"{name}: token stream/pool != delivery stream/pool")
    if name == "policy-verdict-token":
        token_rules(inst, inst.get("aud"), "token")


def main():
    failures = []
    schemas = {}
    for f in sorted(SCHEMAS.glob("*.schema.json")):
        name = f.name.removesuffix(".schema.json")
        schemas[name] = json.loads(f.read_text())
        errs = []
        check_strict(schemas[name], name, errs)
        failures += errs
        print(f"schema  {name}: {'OK' if not errs else 'FAIL'}")

    for f in sorted(EXAMPLES.glob("*.example.json")):
        name = f.name.removesuffix(".example.json")
        inst = json.loads(f.read_text())
        errs = []
        validate(inst, schemas[name], name, errs)
        cross_field(name, inst, errs)
        failures += errs
        print(f"example {name}: {'OK' if not errs else 'FAIL ' + '; '.join(errs)}")

    for f in sorted(EXAMPLES.glob("*.negative-*.json")):
        name = f.name.split(".negative-")[0]
        inst = json.loads(f.read_text())
        errs = []
        validate(inst, schemas[name], name, errs)
        cross_field(name, inst, errs)
        if errs:
            print(f"negative {f.name}: correctly rejected ({errs[0]})")
        else:
            failures.append(f"{f.name}: negative example was ACCEPTED")
            print(f"negative {f.name}: FAIL accepted")

    if failures:
        print(f"\n{len(failures)} failure(s)")
        return 1
    print("\nALL IPC SCHEMA CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
