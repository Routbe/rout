//! ROUT / Delplanche — negative tests: re-exec the real binaries in probe
//! mode and assert forbidden operations are really denied. Landlock may be
//! BLOCKED in a sandbox kernel; that is asserted as BLOCKED, never PASS —
//! the outer harness (tests/run_all.py) counts it separately. Seccomp
//! denials (exec, and socket for activate) must hold unconditionally.

use std::path::PathBuf;
use std::process::Command;

fn probe(bin: &str) -> String {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_rout-activate"))
        .parent()
        .unwrap()
        .join(bin);
    let allowed = std::env::temp_dir().join(format!("rout-probe-allowed-{}", std::process::id()));
    std::fs::create_dir_all(&allowed).unwrap();
    let outside_write =
        std::env::temp_dir().join(format!("rout-probe-outside-{}", std::process::id()));
    let out = Command::new(&exe)
        .args([
            "--selftest-probe",
            "--allowed",
            allowed.to_str().unwrap(),
            "--outside-read",
            "/etc/passwd",
            "--outside-write",
            outside_write.to_str().unwrap(),
        ])
        .output()
        .expect("probe child must run");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    println!("{bin} probe:\n{stdout}");
    stdout
}

#[test]
fn activate_probe_denies_exec_and_socket() {
    let s = probe("rout-activate");
    assert!(s.contains("SECCOMP=APPLIED"), "seccomp must apply: {s}");
    assert!(s.contains("PROBE exec=DENIED"), "exec must be denied: {s}");
    assert!(
        s.contains("PROBE socket=DENIED"),
        "socket must be denied: {s}"
    );
    if s.contains("LANDLOCK=APPLIED") {
        assert!(s.contains("PROBE read-outside=DENIED"), "{s}");
        assert!(s.contains("PROBE write-outside=DENIED"), "{s}");
    } else {
        assert!(
            s.contains("LANDLOCK=BLOCKED"),
            "landlock state must be explicit: {s}"
        );
    }
}

#[cfg(feature = "https")]
#[test]
fn fetch_probe_denies_exec_socket_allowed() {
    let s = probe("rout-fetch");
    assert!(s.contains("SECCOMP=APPLIED"), "seccomp must apply: {s}");
    assert!(s.contains("PROBE exec=DENIED"), "exec must be denied: {s}");
    assert!(s.contains("PROBE socket=ALLOWED"), "fetch may socket: {s}");
    if s.contains("LANDLOCK=APPLIED") {
        assert!(s.contains("PROBE read-outside=DENIED"), "{s}");
        assert!(s.contains("PROBE write-outside=DENIED"), "{s}");
    } else {
        assert!(
            s.contains("LANDLOCK=BLOCKED"),
            "landlock state must be explicit: {s}"
        );
    }
}
