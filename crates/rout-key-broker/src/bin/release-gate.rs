//! rout-release-gate: a release may proceed only if ALL hold:
//!   1. two independent reproducible builds and the presented
//!      artifact have the identical SHA-256 digest;
//!   2. the pinned hardware key signed the release statement over
//!      that digest + git commit + epoch;
//!   3. that exact statement is included in the transparency log
//!      under a checkpoint signed by the pinned log key.
//!
//! Any missing/tampered evidence refuses (exit 1). Public keys are
//! pinned by release policy (flags from the policy file in CI/prod),
//! never taken from the artifact.
//!
//! `keygen-ephemeral` / `sign-ephemeral` exist ONLY so CI can prove
//! the gate with throwaway keys; both refuse unless
//! ROUT_EPHEMERAL_CI=1, and production hardware signing happens on
//! the hardware token, never in this binary.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use rout_key_broker::*;
use std::collections::BTreeMap;
use zeroize::Zeroize;

fn flags() -> BTreeMap<String, String> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i + 1 < args.len() {
        out.insert(
            args[i].trim_start_matches("--").to_string(),
            args[i + 1].clone(),
        );
        i += 2;
    }
    out
}

fn need<'a>(f: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, String> {
    f.get(k)
        .map(|s| s.as_str())
        .ok_or_else(|| format!("--{k} required"))
}

fn ephemeral_guard() -> Result<(), String> {
    if std::env::var("ROUT_EPHEMERAL_CI").as_deref() == Ok("1") {
        eprintln!("WARNING: ephemeral CI key operation; never for a real release");
        Ok(())
    } else {
        Err("ephemeral key ops refused outside CI (ROUT_EPHEMERAL_CI=1)".into())
    }
}

fn run() -> Result<(), String> {
    let cmd = std::env::args()
        .nth(1)
        .ok_or("subcommand required: verify|keygen-ephemeral|sign-ephemeral")?;
    let f = flags();
    match cmd.as_str() {
        "verify" => {
            let artifact = std::fs::read(need(&f, "artifact")?).map_err(|e| e.to_string())?;
            let digest = sha256(&artifact);
            let proof_text =
                std::fs::read_to_string(need(&f, "proof")?).map_err(|e| e.to_string())?;
            let mut proof = Vec::new();
            for line in proof_text.lines().filter(|l| !l.trim().is_empty()) {
                proof.push(unhex::<32>(line).map_err(|e| e.to_string())?);
            }
            let ev = ReleaseEvidence {
                epoch: need(&f, "epoch")?.parse().map_err(|_| "bad epoch")?,
                git_sha: &unhex::<20>(need(&f, "git-sha")?).map_err(|e| e.to_string())?,
                artifact_digest: &digest,
                build_digest_a: &unhex::<32>(need(&f, "digest-a")?).map_err(|e| e.to_string())?,
                build_digest_b: &unhex::<32>(need(&f, "digest-b")?).map_err(|e| e.to_string())?,
                hardware_pubkey: &unhex::<32>(need(&f, "hardware-pubkey")?)
                    .map_err(|e| e.to_string())?,
                hardware_sig: &unhex::<64>(need(&f, "hardware-sig")?).map_err(|e| e.to_string())?,
                log_pubkey: &unhex::<32>(need(&f, "log-pubkey")?).map_err(|e| e.to_string())?,
                tree_size: need(&f, "tree-size")?
                    .parse()
                    .map_err(|_| "bad tree-size")?,
                checkpoint_root: &unhex::<32>(need(&f, "checkpoint-root")?)
                    .map_err(|e| e.to_string())?,
                checkpoint_sig: &unhex::<64>(need(&f, "checkpoint-sig")?)
                    .map_err(|e| e.to_string())?,
                leaf_index: need(&f, "leaf-index")?
                    .parse()
                    .map_err(|_| "bad leaf-index")?,
                inclusion_proof: &proof,
            };
            verify_release(&ev).map_err(|e| format!("RELEASE REFUSED: {e}"))?;
            println!(
                "RELEASE GATE PASS digest={} epoch={}",
                hex(&digest),
                ev.epoch
            );
            Ok(())
        }
        "keygen-ephemeral" => {
            ephemeral_guard()?;
            let mut seed = [0u8; 32];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut fh| std::io::Read::read_exact(&mut fh, &mut seed))
                .map_err(|e| e.to_string())?;
            let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            std::fs::write(need(&f, "seed-out")?, seed).map_err(|e| e.to_string())?;
            seed.zeroize();
            println!("pubkey={}", hex(&pk));
            Ok(())
        }
        "sign-ephemeral" => {
            ephemeral_guard()?;
            let mut seed = std::fs::read(need(&f, "seed")?).map_err(|e| e.to_string())?;
            if seed.len() != 32 {
                return Err("seed must be 32 bytes".into());
            }
            let statement = release_statement(
                need(&f, "epoch")?.parse().map_err(|_| "bad epoch")?,
                &unhex::<32>(need(&f, "digest")?).map_err(|e| e.to_string())?,
                &unhex::<20>(need(&f, "git-sha")?).map_err(|e| e.to_string())?,
            );
            let key = SigningKey::from_bytes(seed.as_slice().try_into().unwrap());
            seed.zeroize();
            println!("sig={}", hex(&key.sign(&statement).to_bytes()));
            // Leaf hash so CI can build the tlog without reimplementing
            // the canonical encoding in shell/python.
            println!("leaf={}", hex(&leaf_hash(&statement)));
            Ok(())
        }
        other => Err(format!("unknown subcommand {other}")),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("rout-release-gate: {e}");
        std::process::exit(1);
    }
}
