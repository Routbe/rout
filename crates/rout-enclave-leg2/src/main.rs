//! rout-enclave-leg2 CLI (ROUT / Delplanche). Verifier only: this binary
//! never accepts, generates or stores a private key. Signing happens in
//! the owner's device enclave (browser WebAuthn page / tpm2-tools).
#![deny(unsafe_code)]

use rout_enclave_leg2::*;
use serde_json::{json, Value};
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read {}: {}", path, e))
}
fn read_json(path: &str) -> Result<Value, String> {
    serde_json::from_slice(&read(path)?).map_err(|e| format!("json {}: {}", path, e))
}
fn b64(v: &Value, key: &str) -> Result<Vec<u8>, String> {
    let s = v
        .get(key)
        .and_then(|x| x.as_str())
        .ok_or(format!("missing {}", key))?;
    b64url_decode(s).map_err(|e| e.to_string())
}
fn hex32(s: &str, what: &str) -> Result<[u8; 32], String> {
    hex_decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| format!("{} must be 32 bytes hex", what))
}

fn run(args: &[String]) -> Result<Value, (u8, String)> {
    // Hard rule: private-key material is refused at the door.
    for a in args {
        let l = a.to_ascii_lowercase();
        if l.contains("private") || l.contains("secret-key") || l.contains("seed") {
            return Err((
                64,
                "REFUSED: this verifier never accepts private-key material".into(),
            ));
        }
    }
    match args.get(1).map(|s| s.as_str()) {
        Some("challenge") => {
            let purpose = arg(args, "--purpose").ok_or((64, "--purpose".into()))?;
            let digest = hex32(
                &arg(args, "--digest-hex").ok_or((64, "--digest-hex".into()))?,
                "digest",
            )
            .map_err(|e| (64, e))?;
            let nonce = hex32(
                &arg(args, "--nonce-hex").ok_or((64, "--nonce-hex".into()))?,
                "nonce",
            )
            .map_err(|e| (64, e))?;
            let expiry: u64 = arg(args, "--expiry-unix")
                .and_then(|s| s.parse().ok())
                .ok_or((64, "--expiry-unix".into()))?;
            let c = derive_challenge(&purpose, &digest, &nonce, expiry);
            Ok(
                json!({"challenge_b64url": b64url_encode(&c), "challenge_hex": hex_encode(&c),
                      "purpose": purpose, "expiry_unix": expiry, "domain": "ROUT-ENCLAVE-LEG2-v1"}),
            )
        }
        Some("verify-webauthn") => {
            let assertion = read_json(&arg(args, "--assertion").ok_or((64, "--assertion".into()))?)
                .map_err(|e| (64, e))?;
            let policy = read_json(&arg(args, "--policy").ok_or((64, "--policy".into()))?)
                .map_err(|e| (64, e))?;
            let resp = assertion.get("response").unwrap_or(&assertion);
            let a = WebAuthnAssertion {
                credential_id: b64(&assertion, "id").map_err(|e| (64, e))?,
                authenticator_data: b64(resp, "authenticatorData").map_err(|e| (64, e))?,
                client_data_json: b64(resp, "clientDataJSON").map_err(|e| (64, e))?,
                signature_der: b64(resp, "signature").map_err(|e| (64, e))?,
            };
            let cose_or_sec1 = policy
                .get("public_key_cose_b64url")
                .and_then(|v| v.as_str())
                .map(|s| {
                    b64url_decode(s)
                        .map_err(|e| e.to_string())
                        .and_then(|c| cose_es256_to_sec1(&c).map_err(|e| e.to_string()))
                })
                .transpose()
                .map_err(|e: String| (64, e))?;
            let sec1 = match cose_or_sec1 {
                Some(s) => s,
                None => hex_decode(
                    policy
                        .get("public_key_sec1_hex")
                        .and_then(|v| v.as_str())
                        .ok_or((
                            64,
                            "policy public_key_sec1_hex or public_key_cose_b64url".into(),
                        ))?,
                )
                .map_err(|e| (2, e.to_string()))?,
            };
            let p = WebAuthnPolicy {
                rp_id: policy
                    .get("rp_id")
                    .and_then(|v| v.as_str())
                    .ok_or((64, "policy rp_id".into()))?
                    .into(),
                allowed_origins: policy
                    .get("allowed_origins")
                    .and_then(|v| v.as_array())
                    .ok_or((64, "policy allowed_origins".into()))?
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect(),
                expected_challenge: hex32(
                    policy
                        .get("expected_challenge_hex")
                        .and_then(|v| v.as_str())
                        .ok_or((64, "policy expected_challenge_hex".into()))?,
                    "challenge",
                )
                .map_err(|e| (64, e))?,
                require_user_verification: policy
                    .get("require_user_verification")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true),
                prev_sign_count: policy
                    .get("prev_sign_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32,
                pinned_credential_id: b64(&policy, "pinned_credential_id_b64url")
                    .map_err(|e| (64, e))?,
                public_key_sec1: sec1,
            };
            match verify_webauthn_assertion(&a, &p) {
                Ok(v) => Ok(
                    json!({"verdict": "VERIFIED", "leg": "owner-device-enclave-webauthn",
                    "sign_count": v.sign_count, "user_verified": v.user_verified,
                    "credential_id_sha256": hex_encode(&v.credential_id_sha256),
                    "hardware_claim": false,
                    "hardware_claim_note": "false until attestation chain verified out-of-band"}),
                ),
                Err(e) => Err((2, e.to_string())),
            }
        }
        Some("verify-tpm-quote") => {
            let attest = read(&arg(args, "--attest").ok_or((64, "--attest".into()))?)
                .map_err(|e| (64, e))?;
            let signature = read(&arg(args, "--signature").ok_or((64, "--signature".into()))?)
                .map_err(|e| (64, e))?;
            let challenge = hex32(
                &arg(args, "--challenge-hex").ok_or((64, "--challenge-hex".into()))?,
                "challenge",
            )
            .map_err(|e| (64, e))?;
            let ak = hex_decode(
                &arg(args, "--ak-pub-sec1-hex").ok_or((64, "--ak-pub-sec1-hex".into()))?,
            )
            .map_err(|e| (64, e.to_string()))?;
            let mut pcrs = Vec::new();
            for pair in arg(args, "--pcr-values")
                .ok_or((64, "--pcr-values 0:hex,7:hex".into()))?
                .split(',')
            {
                let (i, h) = pair.split_once(':').ok_or((64, "pcr pair".into()))?;
                pcrs.push((
                    i.parse::<u8>().map_err(|_| (64, "pcr index".into()))?,
                    hex32(h, "pcr value").map_err(|e| (64, e))?,
                ));
            }
            let required: Vec<u8> = arg(args, "--required-pcrs")
                .unwrap_or_else(|| "0,7".into())
                .split(',')
                .filter_map(|s| s.parse().ok())
                .collect();
            let p = TpmPolicy {
                expected_challenge: challenge,
                required_pcrs_sha256: required,
                pcr_values_sha256: pcrs,
                ak_public_key_sec1: ak,
            };
            match verify_tpm_quote(&attest, &signature, &p) {
                Ok(v) => Ok(
                    json!({"verdict": "VERIFIED", "leg": "owner-device-enclave-tpm2-quote",
                    "pcrs_sha256": v.pcrs, "firmware_version": v.firmware_version,
                    "hardware_claim": false,
                    "hardware_claim_note": "false until EK/AK credential activation verified out-of-band"}),
                ),
                Err(e) => Err((2, e.to_string())),
            }
        }
        Some("version") => Ok(
            json!({"name": "rout-enclave-leg2", "version": env!("CARGO_PKG_VERSION"),
                                    "attribution": "ROUT / Delplanche", "private_keys": "never accepted"}),
        ),
        _ => Err((
            64,
            "usage: rout-enclave-leg2 challenge|verify-webauthn|verify-tpm-quote|version".into(),
        )),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
            ExitCode::from(0)
        }
        Err((code, msg)) => {
            eprintln!("{}", msg);
            ExitCode::from(code)
        }
    }
}
