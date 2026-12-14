#!/usr/bin/env python3
"""Diagnose a reproducibility failure between two OCI image tars.

Usage: repro-diff.py <a.tar> <b.tar>

Prints the manifest/config/layer digests of both images and, for every
layer whose digest differs, the per-file differences inside the layer
(path, size, sha256, and the first differing byte offset with a short
printable context for text files). Read-only; exits 0 when the tars are
identical, 1 when they differ. Used by the assurance workflow so a
failure names the exact nondeterministic file instead of a byte offset
in a 40 MB tar.
"""
import gzip
import hashlib
import io
import json
import sys
import tarfile


def read_oci(path):
    blobs = {}
    with tarfile.open(path) as tar:
        for member in tar.getmembers():
            if member.isfile():
                blobs[member.name] = tar.extractfile(member).read()
    index = json.loads(blobs["index.json"])
    manifest_digest = index["manifests"][0]["digest"].removeprefix("sha256:")
    manifest = json.loads(blobs[f"blobs/sha256/{manifest_digest}"])
    config_digest = manifest["config"]["digest"].removeprefix("sha256:")
    config = json.loads(blobs[f"blobs/sha256/{config_digest}"])
    return blobs, manifest, config


def layer_files(blob):
    raw = gzip.decompress(blob) if blob[:2] == b"\x1f\x8b" else blob
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for member in tar.getmembers():
            if member.isfile():
                data = tar.extractfile(member).read()
                files[member.name] = (member.size, hashlib.sha256(data).hexdigest(), data)
            else:
                files[member.name] = (member.size, f"type:{member.type!r}", b"")
    return files


def context(data, offset):
    start = max(0, offset - 60)
    snippet = data[start : offset + 60]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in snippet)


def main():
    a_path, b_path = sys.argv[1], sys.argv[2]
    a_blobs, a_manifest, a_config = read_oci(a_path)
    b_blobs, b_manifest, b_config = read_oci(b_path)
    print(f"config created: A={a_config.get('created')} B={b_config.get('created')}")
    a_layers = [layer["digest"] for layer in a_manifest["layers"]]
    b_layers = [layer["digest"] for layer in b_manifest["layers"]]
    if a_layers == b_layers and a_config == b_config:
        print("manifests, configs and layers identical")
        return 0
    for i, (a_digest, b_digest) in enumerate(zip(a_layers, b_layers)):
        mark = "same" if a_digest == b_digest else "DIFF"
        print(f"layer {i}: {mark} A={a_digest} B={b_digest}")
        if a_digest == b_digest:
            continue
        a_files = layer_files(a_blobs[f"blobs/sha256/{a_digest.removeprefix('sha256:')}"])
        b_files = layer_files(b_blobs[f"blobs/sha256/{b_digest.removeprefix('sha256:')}"])
        for name in sorted(set(a_files) | set(b_files)):
            a_entry, b_entry = a_files.get(name), b_files.get(name)
            if a_entry is None:
                print(f"  only in B: {name}")
            elif b_entry is None:
                print(f"  only in A: {name}")
            elif a_entry[:2] != b_entry[:2]:
                print(f"  differs: {name} size {a_entry[0]}->{b_entry[0]}")
                a_data, b_data = a_entry[2], b_entry[2]
                offset = next(
                    (j for j in range(min(len(a_data), len(b_data))) if a_data[j] != b_data[j]),
                    min(len(a_data), len(b_data)),
                )
                print(f"    first differing byte {offset}")
                print(f"    A: {context(a_data, offset)}")
                print(f"    B: {context(b_data, offset)}")
    if len(a_layers) != len(b_layers):
        print(f"layer count differs: {len(a_layers)} vs {len(b_layers)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
