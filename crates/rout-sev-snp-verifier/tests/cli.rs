//! CLI smoke: fixture generation is duplicated minimally via the library
//! test helpers' approach — here we only assert fail-closed CLI behaviour
//! on garbage inputs (positive path is covered by tests/sev_snp.rs).
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn cli_rejects_garbage_and_missing_args() {
    let bin = env!("CARGO_BIN_EXE_rout-sev-snp-verifier");
    let out = Command::new(bin).output().unwrap();
    assert_eq!(out.status.code(), Some(2)); // usage

    let dir = std::env::temp_dir().join("rout-sev-snp-cli-test");
    std::fs::create_dir_all(&dir).unwrap();
    for n in ["ark.der", "ask.der", "vcek.der", "report.bin"] {
        std::fs::write(dir.join(n), b"garbage").unwrap();
    }
    let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let out = Command::new(bin)
        .args([
            "--ark",
            &p("ark.der"),
            "--ask",
            &p("ask.der"),
            "--vcek",
            &p("vcek.der"),
            "--report",
            &p("report.bin"),
            "--ark-spki-sha256",
            &"00".repeat(32),
            "--measurement",
            &"00".repeat(48),
            "--dm-verity-root",
            &"00".repeat(32),
            "--nonce",
            &"00".repeat(32),
            "--min-tcb",
            "0,0,0,0",
            "--now",
            "1800000000",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("FAIL"));
}
