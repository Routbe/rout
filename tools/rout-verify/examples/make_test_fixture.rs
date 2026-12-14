//! Regenerates `tests/fixtures/valid-graph.json` with a FIXED TEST
//! KEY (seed bytes all 0x07). This key is public by design and must
//! never sign anything real; it exists so the fixture is reproducible
//! and Track 4A can check byte-for-byte interop of the canonical
//! form. The verifier itself contains no signing code.
//!
//! Run: cargo run --example make_test_fixture > tests/fixtures/valid-graph.json

#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use rout_verify::graph::{canonical_unsigned, signed_digest};
use rout_verify::{hex_encode, sha256_hex};
use serde_json::json;

fn main() {
    let subject_digest = sha256_hex(b"rout-verify fixture subject artifact");
    let source_digest = sha256_hex(b"rout-verify fixture source tree");
    let sbom_digest = sha256_hex(b"rout-verify fixture sbom");
    let mut document = json!({
        "schema": "rout.assurance-graph/v1",
        "subject": { "id": "rout-be-release", "digest_sha256": subject_digest },
        "nodes": [
            { "id": "rout-be-release", "kind": "artifact", "digest_sha256": subject_digest },
            { "id": "source-tree", "kind": "source", "digest_sha256": source_digest },
            { "id": "sbom", "kind": "sbom", "digest_sha256": sbom_digest }
        ],
        "edges": [
            { "from": "rout-be-release", "to": "source-tree", "relation": "built-from" },
            { "from": "rout-be-release", "to": "sbom", "relation": "described-by" }
        ],
        "provenance": {
            "builder_id": "https://rout.be/builders/fixture",
            "build_type": "https://rout.be/build-types/fixture/v1",
            "materials": [
                { "uri": "git+https://github.com/Routbe/rout", "digest_sha256": source_digest }
            ]
        },
        "attestations": []
    });

    let signing_key = SigningKey::from_bytes(&[0x07; 32]);
    let canonical = canonical_unsigned(&document).expect("canonical form");
    let mut payload = b"rout.assurance-graph/v1\n".to_vec();
    payload.extend_from_slice(canonical.as_bytes());
    let signature = signing_key.sign(&payload);
    document["attestations"] = json!([{
        "signer_id": "fixture-test-key",
        "public_key_ed25519_hex": hex_encode(signing_key.verifying_key().as_bytes()),
        "signature_ed25519_hex": hex_encode(&signature.to_bytes()),
        "signed_digest_sha256": signed_digest(&document).expect("digest")
    }]);
    println!(
        "{}",
        serde_json::to_string_pretty(&document).expect("serialize")
    );
}
