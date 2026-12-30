//! ROUT / Delplanche — rout-fetch: download a signed bundle into staging
//! over strict HTTPS (TLS 1.3 only, pinned CA/host, zero redirects,
//! SSRF-guarded) and verify it (ROUTMF03 Ed25519 + anti-freeze +
//! per-target SHA-256) under Landlock+seccomp.
//!
//! Modes:
//! - `--manifest-url <https-url>`: fetch manifest, verify signature +
//!   freshness, fetch every target from the same pinned host, write
//!   into `--dest`, MANIFEST.json last (commit marker for activate).
//! - `--url <https-url> --expect-sha256 <hex>`: single-object fetch,
//!   hash-pinned, written as bundle.bin (not activatable alone).
//! - `--manifest <file> --bundle <file> --expect-sha256 <hex>`: local
//!   verification of already-present files (no network).
//!
//! Ordering: argument/CA/DNS/IP validation happens before the sandbox;
//! socket/TLS/HTTP and all writes happen inside it. Any failure leaves
//! no MANIFEST.json in dest, so rout-activate refuses the staging dir.

#![forbid(unsafe_code)]

use rout_edge_sandbox::https::{self, Options};
use rout_edge_sandbox::manifest;
use rout_edge_sandbox::{apply, run_probe, sha256_hex, Error, Policy, Profile};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const HARD_MAX_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Default)]
struct Args {
    manifest_url: Option<String>,
    url: Option<String>,
    manifest: Option<PathBuf>,
    bundle: Option<PathBuf>,
    dest: Option<PathBuf>,
    expect_sha256: Option<String>,
    expect_manifest_sha256: Option<String>,
    allow_hosts: Vec<String>,
    ca_pem: Option<PathBuf>,
    trust_root_pubkeys: Vec<String>,
    threshold: usize,
    max_bytes: u64,
    timeout_secs: u64,
    allow_private_test: bool,
    last_seen_version: u64,
    selftest_probe: bool,
    allowed: Option<PathBuf>,
    outside_read: Option<PathBuf>,
    outside_write: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        threshold: 1,
        max_bytes: DEFAULT_MAX_BYTES,
        timeout_secs: 15,
        ..Default::default()
    };
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    let set_once = |slot: &mut Option<String>, name: &str, v: String| -> Result<(), String> {
        if slot.is_some() {
            return Err(format!("{name} given twice"));
        }
        *slot = Some(v);
        Ok(())
    };
    while i < argv.len() {
        let name = argv[i].as_str();
        let value = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            argv.get(*i)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match name {
            "--selftest-probe" => a.selftest_probe = true,
            "--allow-private-test" => a.allow_private_test = true,
            "--manifest-url" => {
                let v = value(&mut i)?;
                set_once(&mut a.manifest_url, name, v)?;
            }
            "--url" => {
                let v = value(&mut i)?;
                set_once(&mut a.url, name, v)?;
            }
            "--expect-sha256" => {
                let v = value(&mut i)?;
                set_once(&mut a.expect_sha256, name, v)?;
            }
            "--expect-manifest-sha256" => {
                let v = value(&mut i)?;
                set_once(&mut a.expect_manifest_sha256, name, v)?;
            }
            "--allow-host" => a.allow_hosts.push(value(&mut i)?),
            "--trust-root-pubkey" => a.trust_root_pubkeys.push(value(&mut i)?),
            "--manifest" => {
                let v = value(&mut i)?;
                if a.manifest.is_some() {
                    return Err("--manifest given twice".into());
                }
                a.manifest = Some(PathBuf::from(v));
            }
            "--bundle" => {
                let v = value(&mut i)?;
                if a.bundle.is_some() {
                    return Err("--bundle given twice".into());
                }
                a.bundle = Some(PathBuf::from(v));
            }
            "--dest" => {
                let v = value(&mut i)?;
                if a.dest.is_some() {
                    return Err("--dest given twice".into());
                }
                a.dest = Some(PathBuf::from(v));
            }
            "--ca-pem" => {
                let v = value(&mut i)?;
                if a.ca_pem.is_some() {
                    return Err("--ca-pem given twice".into());
                }
                a.ca_pem = Some(PathBuf::from(v));
            }
            "--allowed" => a.allowed = Some(PathBuf::from(value(&mut i)?)),
            "--outside-read" => a.outside_read = Some(PathBuf::from(value(&mut i)?)),
            "--outside-write" => a.outside_write = Some(PathBuf::from(value(&mut i)?)),
            "--threshold" => {
                a.threshold = value(&mut i)?
                    .parse()
                    .map_err(|_| "--threshold must be a positive integer".to_string())?;
                if a.threshold == 0 || a.threshold > 16 {
                    return Err("--threshold out of range 1..=16".into());
                }
            }
            "--max-bytes" => {
                a.max_bytes = value(&mut i)?
                    .parse()
                    .map_err(|_| "--max-bytes must be an integer".to_string())?;
                if a.max_bytes == 0 || a.max_bytes > HARD_MAX_BYTES {
                    return Err(format!("--max-bytes out of range 1..={HARD_MAX_BYTES}"));
                }
            }
            "--timeout-secs" => {
                a.timeout_secs = value(&mut i)?
                    .parse()
                    .map_err(|_| "--timeout-secs must be an integer".to_string())?;
                if a.timeout_secs == 0 || a.timeout_secs > 120 {
                    return Err("--timeout-secs out of range 1..=120".into());
                }
            }
            "--last-seen-version" => {
                a.last_seen_version = value(&mut i)?
                    .parse()
                    .map_err(|_| "--last-seen-version must be an integer".to_string())?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    Ok(a)
}

fn usage() -> &'static str {
    "usage:\n  rout-fetch --manifest-url <https-url> --allow-host <host> --dest <staging-dir> \
     (--trust-root-pubkey <64hex> [--threshold N] | --expect-manifest-sha256 <64hex>) \
     [--ca-pem <file>] [--max-bytes N] [--timeout-secs N] [--allow-private-test]\n  \
     rout-fetch --url <https-url> --allow-host <host> --dest <dir> --expect-sha256 <64hex> \
     [--ca-pem <file>] [--max-bytes N] [--allow-private-test]\n  \
     rout-fetch --manifest <ROUTMF03.json> --bundle <file> --dest <staging-dir> --expect-sha256 <64hex>"
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn trust_root(args: &Args) -> Result<Vec<(String, [u8; 32])>, String> {
    let mut out = Vec::new();
    for hex in &args.trust_root_pubkeys {
        if !is_hex64(hex) {
            return Err("--trust-root-pubkey must be 64 hex chars (Ed25519 pubkey)".into());
        }
        let bytes = manifest::hex_decode(hex).ok_or("bad trust-root hex")?;
        let pubkey: [u8; 32] = bytes.try_into().map_err(|_| "trust-root pubkey length")?;
        out.push((manifest::key_id(&pubkey), pubkey));
    }
    Ok(out)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// dest must be absolute, fresh (absent or empty dir). Created before
/// the sandbox so Landlock can pin it; writes happen inside.
fn prepare_dest(dest: &Path) -> Result<(), String> {
    if !dest.is_absolute() {
        return Err(format!("--dest must be absolute: {}", dest.display()));
    }
    if dest.exists() {
        if !dest.is_dir() {
            return Err(format!(
                "--dest exists and is not a directory: {}",
                dest.display()
            ));
        }
        let mut entries =
            std::fs::read_dir(dest).map_err(|e| format!("read --dest {}: {e}", dest.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "--dest must be empty (refusing to mix into existing staging): {}",
                dest.display()
            ));
        }
    } else {
        std::fs::create_dir_all(dest)
            .map_err(|e| format!("create --dest {}: {e}", dest.display()))?;
    }
    Ok(())
}

fn apply_fetch_sandbox(read_paths: Vec<PathBuf>, dest: &Path) -> Result<(), (String, u8)> {
    let policy = Policy {
        read_paths,
        write_paths: vec![dest.to_path_buf()],
        profile: Profile::Fetch,
    };
    apply(&policy).map_err(|e| {
        let code = if matches!(e, Error::Blocked(_)) { 3 } else { 1 };
        (format!("rout-fetch sandbox: {e}"), code)
    })?;
    Ok(())
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let mut f =
        std::fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync {}: {e}", path.display()))?;
    Ok(())
}

fn https_options(args: &Args) -> Result<Options, String> {
    let ca_pem = match &args.ca_pem {
        Some(p) => {
            Some(std::fs::read(p).map_err(|e| format!("read --ca-pem {}: {e}", p.display()))?)
        }
        None => None,
    };
    Ok(Options {
        allow_hosts: args.allow_hosts.clone(),
        ca_pem,
        allow_private_test: args.allow_private_test,
        timeout: Duration::from_secs(args.timeout_secs),
    })
}

fn run_manifest_url(args: &Args, manifest_url: &str, dest: &Path) -> Result<(), (String, u8)> {
    let fail = |m: String| (m, 1u8);
    let root = trust_root(args).map_err(fail)?;
    if root.is_empty() && args.expect_manifest_sha256.is_none() {
        return Err(fail(
            "refusing unverified manifest: give --trust-root-pubkey or --expect-manifest-sha256"
                .into(),
        ));
    }
    if let Some(pin) = &args.expect_manifest_sha256 {
        if !is_hex64(pin) {
            return Err(fail("--expect-manifest-sha256 must be 64 hex".into()));
        }
    }
    let opts = https_options(args).map_err(fail)?;
    // Pre-sandbox: URL/host/DNS/IP/CA validation.
    let prepared = https::prepare(manifest_url, &opts).map_err(fail)?;
    prepare_dest(dest).map_err(fail)?;
    // Inside the sandbox from here: socket + TLS + HTTP + writes.
    apply_fetch_sandbox(vec![], dest)?;

    let resp = https::get(&prepared, manifest::MANIFEST_MAX_BYTES as u64).map_err(fail)?;
    println!(
        "rout-fetch: manifest {} {} peer={} bytes={}",
        resp.tls_version,
        resp.cipher_suite,
        resp.peer,
        resp.body.len()
    );
    if let Some(pin) = &args.expect_manifest_sha256 {
        let actual = sha256_hex(&resp.body);
        if !actual.eq_ignore_ascii_case(pin) {
            return Err(fail(format!(
                "manifest sha256 mismatch actual={actual} expected={pin}"
            )));
        }
    }
    let manifest = if root.is_empty() {
        // Operator pinned the exact manifest SHA-256 above; that pin
        // replaces signature trust, never freshness/schema checks.
        println!("rout-fetch: manifest trust = operator SHA-256 pin (no signature check)");
        manifest::parse_structure(&resp.body, now_unix(), args.last_seen_version)
            .map(|(m, _)| m)
            .map_err(|e| fail(format!("manifest rejected: {e}")))?
    } else {
        manifest::parse_and_verify(
            &resp.body,
            &root,
            args.threshold,
            now_unix(),
            args.last_seen_version,
        )
        .map_err(|e| fail(format!("manifest rejected: {e}")))?
    };
    println!(
        "rout-fetch: manifest version={} targets={} valid_signatures={} age={}s max_age={}s",
        manifest.version,
        manifest.targets.len(),
        manifest.valid_signatures,
        now_unix() - manifest.issued_at,
        manifest.max_age_seconds
    );

    let base = prepared.url.base_dir();
    let mut total: u64 = 0;
    let mut written: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<(), String> {
        for (path, target) in &manifest.targets {
            if !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
                || path
                    .split('/')
                    .any(|s| s.is_empty() || s == "." || s == "..")
            {
                return Err(format!("target path not fetchable safely: {path:?}"));
            }
            total = total
                .checked_add(target.size)
                .ok_or("target size overflow")?;
            if target.size > args.max_bytes || total > args.max_bytes {
                return Err(format!(
                    "target {path} size {} exceeds --max-bytes {} (total {total})",
                    target.size, args.max_bytes
                ));
            }
            let target_prepared = prepared.with_path(format!("{base}{path}"));
            let resp = https::get(&target_prepared, target.size)?;
            if resp.body.len() as u64 != target.size {
                return Err(format!(
                    "target {path}: size mismatch {} != {}",
                    resp.body.len(),
                    target.size
                ));
            }
            let actual = sha256_hex(&resp.body);
            if actual != target.sha256 {
                return Err(format!(
                    "target {path}: sha256 mismatch actual={actual} expected={}",
                    target.sha256
                ));
            }
            let out_path = dest.join(path);
            write_synced(&out_path, &resp.body)?;
            written.push(out_path);
            println!(
                "rout-fetch: target {path} bytes={} sha256={} {}",
                resp.body.len(),
                actual,
                resp.tls_version
            );
        }
        // Commit marker last: without MANIFEST.json, activate refuses.
        write_synced(&dest.join("MANIFEST.json"), &resp.body)?;
        Ok(())
    })();
    if let Err(e) = result {
        // Best-effort cleanup of partial staging (no commit marker).
        for p in &written {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_file(dest.join("MANIFEST.json"));
        return Err(fail(e));
    }
    println!(
        "rout-fetch: staged version={} dest={} total_bytes={total}",
        manifest.version,
        dest.display()
    );
    Ok(())
}

fn run_single_url(args: &Args, url: &str, dest: &Path) -> Result<(), (String, u8)> {
    let fail = |m: String| (m, 1u8);
    let expect = args
        .expect_sha256
        .as_deref()
        .ok_or_else(|| fail("--url mode requires --expect-sha256".into()))?;
    if !is_hex64(expect) {
        return Err(fail("--expect-sha256 must be 64 hex".into()));
    }
    let opts = https_options(args).map_err(fail)?;
    let prepared = https::prepare(url, &opts).map_err(fail)?;
    prepare_dest(dest).map_err(fail)?;
    apply_fetch_sandbox(vec![], dest)?;
    let resp = https::get(&prepared, args.max_bytes).map_err(fail)?;
    let actual = sha256_hex(&resp.body);
    if !actual.eq_ignore_ascii_case(expect) {
        return Err(fail(format!(
            "bundle sha256 mismatch actual={actual} expected={expect}"
        )));
    }
    write_synced(&dest.join("bundle.bin"), &resp.body).map_err(fail)?;
    println!(
        "rout-fetch: staged bundle.bin bytes={} sha256={actual} {} {} peer={} dest={} \
         (no MANIFEST.json: not activatable alone)",
        resp.body.len(),
        resp.tls_version,
        resp.cipher_suite,
        resp.peer,
        dest.display()
    );
    Ok(())
}

fn run_local(args: &Args, dest: &Path) -> Result<(), (String, u8)> {
    let fail = |m: String| (m, 1u8);
    let (manifest_path, bundle_path, expect) =
        match (&args.manifest, &args.bundle, &args.expect_sha256) {
            (Some(m), Some(b), Some(s)) => (m, b, s),
            _ => return Err((usage().to_string(), 2)),
        };
    if !is_hex64(expect) {
        return Err(fail("--expect-sha256 must be 64 hex".into()));
    }
    prepare_dest(dest).map_err(fail)?;
    let policy_reads = vec![
        manifest_path
            .parent()
            .unwrap_or(manifest_path)
            .to_path_buf(),
        bundle_path.parent().unwrap_or(bundle_path).to_path_buf(),
    ];
    apply_fetch_sandbox(policy_reads, dest)?;
    let manifest_bytes =
        std::fs::read(manifest_path).map_err(|e| fail(format!("read manifest: {e}")))?;
    let root = trust_root(args).map_err(fail)?;
    if root.is_empty() {
        if !manifest_bytes.windows(8).any(|w| w == b"ROUTMF03") {
            return Err(fail("manifest magic ROUTMF03 missing, refusing".into()));
        }
        eprintln!(
            "rout-fetch: WARNING local mode without --trust-root-pubkey: \
             magic+sha256 only, signature/freshness NOT verified"
        );
    } else {
        let m = manifest::parse_and_verify(
            &manifest_bytes,
            &root,
            args.threshold,
            now_unix(),
            args.last_seen_version,
        )
        .map_err(|e| fail(format!("manifest rejected: {e}")))?;
        println!(
            "rout-fetch: local manifest version={} valid_signatures={}",
            m.version, m.valid_signatures
        );
    }
    let bundle_bytes = std::fs::read(bundle_path).map_err(|e| fail(format!("read bundle: {e}")))?;
    if bundle_bytes.len() as u64 > args.max_bytes {
        return Err(fail(format!(
            "bundle {} bytes exceeds --max-bytes {}",
            bundle_bytes.len(),
            args.max_bytes
        )));
    }
    let actual = sha256_hex(&bundle_bytes);
    if !actual.eq_ignore_ascii_case(expect) {
        return Err(fail(format!(
            "bundle sha256 mismatch actual={actual} expected={expect}"
        )));
    }
    write_synced(&dest.join("bundle.bin"), &bundle_bytes).map_err(fail)?;
    write_synced(&dest.join("MANIFEST.json"), &manifest_bytes).map_err(fail)?;
    println!(
        "rout-fetch: staged bundle sha256={actual} dest={}",
        dest.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rout-fetch: {e}\n{}", usage());
            return ExitCode::from(2);
        }
    };
    if args.selftest_probe {
        let allowed = args
            .allowed
            .clone()
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let policy = Policy {
            read_paths: vec![allowed.clone()],
            write_paths: vec![allowed],
            profile: Profile::Fetch,
        };
        let outside_read = args
            .outside_read
            .clone()
            .unwrap_or_else(|| PathBuf::from("/etc/passwd"));
        let outside_write = args
            .outside_write
            .clone()
            .unwrap_or_else(|| PathBuf::from("/etc/rout-probe"));
        return ExitCode::from(run_probe(&policy, &outside_read, &outside_write) as u8);
    }
    let modes = args.manifest_url.is_some() as u8
        + args.url.is_some() as u8
        + args.manifest.is_some() as u8;
    if modes != 1 {
        eprintln!(
            "rout-fetch: exactly one of --manifest-url/--url/--manifest required\n{}",
            usage()
        );
        return ExitCode::from(2);
    }
    let dest = match &args.dest {
        Some(d) => d.clone(),
        None => {
            eprintln!("rout-fetch: --dest required\n{}", usage());
            return ExitCode::from(2);
        }
    };
    let result = if let Some(u) = &args.manifest_url {
        run_manifest_url(&args, u, &dest)
    } else if let Some(u) = &args.url {
        run_single_url(&args, u, &dest)
    } else {
        run_local(&args, &dest)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((msg, code)) => {
            eprintln!("rout-fetch: {msg}");
            ExitCode::from(code)
        }
    }
}
