//! rout-key-broker: holds zone signing keys in locked, non-dumpable
//! memory and answers typed domain RPC only, one Unix socket per
//! trust zone, peer-uid checked via SO_PEERCRED.
//!
//! There is deliberately no generic-sign, key-export, decrypt or
//! unwrap operation: a fully compromised caller in one zone can at
//! most obtain rate-limited signatures over canonical statements of
//! that zone's own domain, bound to the current monotone epoch.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use rout_key_broker::*;
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const MAGIC: &[u8; 4] = b"RKB1";
const OP_SIGN: u8 = 0x01;
const OP_STATUS: u8 = 0x7f;
const MAX_PAYLOAD: usize = 128;

struct Breaker {
    limit: u32,
    window_start: Instant,
    count: u32,
    tripped: bool,
}

impl Breaker {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            window_start: Instant::now(),
            count: 0,
            tripped: false,
        }
    }
    /// Bulk-exfil breaker: fixed window cap per zone. Tripping
    /// locks the zone until an admin epoch advance (operator
    /// intervention) or restart; it never auto-resets.
    fn charge(&mut self) -> Result<(), u8> {
        if self.tripped {
            return Err(4);
        }
        if self.window_start.elapsed() > Duration::from_secs(60) {
            self.window_start = Instant::now();
            self.count = 0;
        }
        self.count += 1;
        if self.count > self.limit {
            self.tripped = true;
            eprintln!("breaker tripped: zone locked until epoch advance");
            return Err(4);
        }
        Ok(())
    }
}

struct Config {
    runtime_dir: PathBuf,
    expect_uid: u32,
    peer_uid: BTreeMap<&'static str, u32>,
    breaker_max: Option<u32>,
    initial_epoch: u64,
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        runtime_dir: PathBuf::from("/run/rout-key-broker"),
        expect_uid: u32::MAX,
        peer_uid: BTreeMap::new(),
        breaker_max: None,
        initial_epoch: 1,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let val = args.get(i + 1).ok_or("missing flag value")?.clone();
        match args[i].as_str() {
            "--runtime-dir" => cfg.runtime_dir = PathBuf::from(val),
            "--expect-uid" => cfg.expect_uid = val.parse().map_err(|_| "bad uid")?,
            "--breaker-max" => cfg.breaker_max = Some(val.parse().map_err(|_| "bad breaker")?),
            "--epoch" => cfg.initial_epoch = val.parse().map_err(|_| "bad epoch")?,
            "--peer-uid" => {
                let (zone, uid) = val.split_once('=').ok_or("peer-uid zone=uid")?;
                let zone = Zone::ALL
                    .iter()
                    .find(|z| z.name() == zone)
                    .ok_or("unknown zone")?
                    .name();
                cfg.peer_uid
                    .insert(zone, uid.parse().map_err(|_| "bad peer uid")?);
            }
            other => return Err(format!("unknown flag {other}")),
        }
        i += 2;
    }
    if cfg.expect_uid == u32::MAX {
        return Err("--expect-uid is required (dedicated broker uid)".into());
    }
    Ok(cfg)
}

/// Key page: page-aligned, mlock'ed (never swapped), MADV_DONTDUMP
/// (excluded from core dumps), zeroized on drop. Seeds live only
/// here; a SigningKey is materialised per operation and dropped
/// (zeroize feature) immediately after signing.
struct KeyPage {
    buf: Vec<u8>,
    offset: usize,
    _lock: region::LockGuard,
}

impl KeyPage {
    fn new(seeds: &[u8; 128]) -> Result<Self, String> {
        let mut buf = vec![0u8; 8192];
        let addr = buf.as_mut_ptr() as usize;
        let offset = (4096 - addr % 4096) % 4096;
        buf[offset..offset + 128].copy_from_slice(seeds);
        // mlock via region's safe API (the nix mlock wrapper is
        // not callable from safe code). MADV_DONTDUMP has
        // no safe wrapper; coredump_filter=0 at startup excludes
        // every mapping from core dumps, a superset of DONTDUMP on
        // this page, on top of PR_SET_DUMPABLE=0.
        let lock = region::lock(buf.as_ptr().wrapping_add(offset), 4096)
            .map_err(|e| format!("mlock: {e}"))?;
        Ok(Self {
            buf,
            offset,
            _lock: lock,
        })
    }
    fn sign(&self, key_index: usize, msg: &[u8]) -> [u8; 64] {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(
            &self.buf[self.offset + key_index * 32..self.offset + key_index * 32 + 32],
        );
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        key.sign(msg).to_bytes()
    }
    fn pubkey(&self, key_index: usize) -> [u8; 32] {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(
            &self.buf[self.offset + key_index * 32..self.offset + key_index * 32 + 32],
        );
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        seed.zeroize();
        pk
    }
}

impl Drop for KeyPage {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

struct Broker {
    keys: KeyPage,
    epoch: u64,
    epoch_file: std::fs::File,
    breakers: BTreeMap<&'static str, Breaker>,
}

impl Broker {
    fn persist_epoch(&mut self) -> std::io::Result<()> {
        let mut rec = [0u8; 16];
        rec[..8].copy_from_slice(&self.epoch.to_be_bytes());
        let tag = sha256(&rec[..8]);
        rec[8..].copy_from_slice(&tag[..8]);
        self.epoch_file.seek(SeekFrom::Start(0))?;
        self.epoch_file.write_all(&rec)?;
        self.epoch_file.sync_all()
    }

    fn dispatch(&mut self, zone: Zone, opcode: u8, epoch: u64, p: &[u8]) -> (u8, Vec<u8>) {
        if epoch != self.epoch {
            return (2, vec![]); // stale/future epoch: monotone gate
        }
        match opcode {
            OP_STATUS if p.is_empty() => {
                let b = &self.breakers[zone.name()];
                let mut out = self.epoch.to_be_bytes().to_vec();
                out.push(b.tripped as u8);
                out.extend_from_slice(&b.count.to_be_bytes());
                out.extend_from_slice(
                    &zone
                        .key_index()
                        .map(|i| self.keys.pubkey(i))
                        .unwrap_or([0; 32]),
                );
                (0, out)
            }
            OP_SIGN => self.sign_typed(zone, p),
            _ => (3, vec![]), // no other operation exists
        }
    }

    fn sign_typed(&mut self, zone: Zone, p: &[u8]) -> (u8, Vec<u8>) {
        let msg = match (zone, p.len()) {
            (Zone::Identity, 57) => {
                let audience = p[32];
                let expiry = u64::from_be_bytes(p[33..41].try_into().unwrap());
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if !(1..=4).contains(&audience) || expiry + 300 < now || expiry > now + 86_400 {
                    return (6, vec![]);
                }
                canon_identity(
                    self.epoch,
                    p[..32].try_into().unwrap(),
                    audience,
                    expiry,
                    p[41..57].try_into().unwrap(),
                )
            }
            (Zone::Audit, 52) => {
                let day = u32::from_be_bytes(p[..4].try_into().unwrap());
                if day == 0 {
                    return (6, vec![]);
                }
                canon_audit(
                    self.epoch,
                    day,
                    u64::from_be_bytes(p[4..12].try_into().unwrap()),
                    u64::from_be_bytes(p[12..20].try_into().unwrap()),
                    p[20..52].try_into().unwrap(),
                )
            }
            (Zone::Release, 52) => {
                if p[32..52].iter().all(|b| *b == 0) {
                    return (6, vec![]);
                }
                canon_release(
                    self.epoch,
                    p[..32].try_into().unwrap(),
                    p[32..52].try_into().unwrap(),
                )
            }
            (Zone::Transparency, 40) => {
                let size = u64::from_be_bytes(p[..8].try_into().unwrap());
                if size == 0 {
                    return (6, vec![]);
                }
                canon_checkpoint(self.epoch, size, p[8..40].try_into().unwrap())
            }
            (Zone::Admin, 8) => {
                // Admin zone holds no key; its only op advances the
                // monotone epoch (and thereby resets breakers).
                let new = u64::from_be_bytes(p.try_into().unwrap());
                if new <= self.epoch || new > self.epoch + 1_000_000 {
                    return (7, vec![]);
                }
                if let Err(code) = self.breakers.get_mut("admin").unwrap().charge() {
                    return (code, vec![]);
                }
                self.epoch = new;
                if self.persist_epoch().is_err() {
                    eprintln!("epoch persist failed; exiting fail-closed");
                    std::process::exit(3);
                }
                for b in self.breakers.values_mut() {
                    b.tripped = false;
                    b.count = 0;
                    b.window_start = Instant::now();
                }
                return (0, self.epoch.to_be_bytes().to_vec());
            }
            _ => return (6, vec![]), // exact payload size per typed op
        };
        if let Err(code) = self.breakers.get_mut(zone.name()).unwrap().charge() {
            return (code, vec![]);
        }
        let sig = self.keys.sign(zone.key_index().unwrap(), &msg);
        (0, sig.to_vec())
    }
}

fn handle(broker: &mut Broker, zone: Zone, allowed_uid: u32, mut stream: UnixStream) {
    let peer = nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials);
    match peer {
        Ok(cred) if cred.uid() == allowed_uid => {}
        other => {
            eprintln!(
                "peer denied on {} socket: {:?} (allowed uid {})",
                zone.name(),
                other.map(|c| c.uid()),
                allowed_uid
            );
            let _ = stream.write_all(&[5, 0, 0]);
            return;
        }
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut header = [0u8; 16];
    if stream.read_exact(&mut header).is_err() {
        return;
    }
    let (status, payload) = if &header[..4] != MAGIC || header[4] != 1 {
        (1, vec![])
    } else {
        let len = u16::from_be_bytes(header[14..16].try_into().unwrap()) as usize;
        if len > MAX_PAYLOAD {
            (1, vec![])
        } else {
            let mut p = vec![0u8; len];
            if stream.read_exact(&mut p).is_err() {
                return;
            }
            let epoch = u64::from_be_bytes(header[6..14].try_into().unwrap());
            broker.dispatch(zone, header[5], epoch, &p)
        }
    };
    let mut resp = vec![status];
    resp.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    resp.extend_from_slice(&payload);
    let _ = stream.write_all(&resp);
}

fn lockdown(runtime_dir: &std::path::Path) -> Result<(), String> {
    use landlock::{Access, RulesetAttr, RulesetCreatedAttr};
    // Landlock: filesystem access confined to the runtime dir
    // (sockets + epoch file already open/bound before this point).
    let abi = landlock::ABI::V3;
    let status = landlock::Ruleset::default()
        .handle_access(landlock::AccessFs::from_all(abi))
        .map_err(|e| format!("landlock handle: {e}"))?
        .create()
        .map_err(|e| format!("landlock create: {e}"))?
        .add_rule(landlock::PathBeneath::new(
            landlock::PathFd::new(runtime_dir).map_err(|e| format!("landlock pathfd: {e}"))?,
            landlock::AccessFs::from_all(abi),
        ))
        .map_err(|e| format!("landlock rule: {e}"))?
        .restrict_self()
        .map_err(|e| format!("landlock restrict: {e}"))?;
    if status.ruleset != landlock::RulesetStatus::FullyEnforced {
        return Err("landlock not fully enforced; refusing to serve".into());
    }
    if std::fs::File::open("/etc/passwd").is_ok() {
        return Err("landlock self-test failed: /etc/passwd readable".into());
    }
    eprintln!("landlock_ok");
    // Seccomp allowlist: only what the serve loop needs. No openat,
    // no socket creation, no execve, no ptrace, no mount.
    let allowed: &[i64] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_accept4,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit_group,
        libc::SYS_futex,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_brk,
        libc::SYS_madvise,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_fcntl,
        libc::SYS_lseek,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_restart_syscall,
        libc::SYS_shutdown,
        libc::SYS_getpid,
        libc::SYS_getuid,
        // musl implements read/write on sockets as recvfrom/sendto;
        // socket creation stays denied, so these can only talk to
        // already-accepted peer connections.
        libc::SYS_recvfrom,
        libc::SYS_sendto,
    ];
    let rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> =
        allowed.iter().map(|n| (*n, vec![])).collect();
    let filter = seccompiler::SeccompFilter::new(
        rules,
        seccompiler::SeccompAction::Errno(libc::EPERM as u32),
        seccompiler::SeccompAction::Allow,
        seccompiler::TargetArch::x86_64,
    )
    .map_err(|e| format!("seccomp filter: {e}"))?;
    let prog: seccompiler::BpfProgram =
        filter.try_into().map_err(|e| format!("seccomp bpf: {e}"))?;
    seccompiler::apply_filter(&prog).map_err(|e| format!("seccomp apply: {e}"))?;
    if std::fs::File::open("/etc/passwd").is_ok()
        || std::net::TcpListener::bind("127.0.0.1:0").is_ok()
    {
        return Err("seccomp self-test failed".into());
    }
    eprintln!("seccomp_ok");
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("rout-key-broker: {e}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    // coredump_filter=0 FIRST, then dumpable=0, each verified by
    // readback, fail-closed, before anything sensitive exists.
    // Order is load-bearing: after PR_SET_DUMPABLE=0 the proc entry
    // becomes root-owned and writing coredump_filter fails EACCES
    // (the previous best-effort write after set_dumpable therefore
    // never took effect). A broker that cannot prove it is
    // non-dumpable must not serve; CI checks this marker plus
    // VmLck > 0 from /proc status.
    std::fs::write("/proc/self/coredump_filter", "0")
        .map_err(|e| format!("coredump_filter write: {e}"))?;
    let filter = std::fs::read_to_string("/proc/self/coredump_filter")
        .map_err(|e| format!("coredump_filter readback: {e}"))?;
    if u64::from_str_radix(filter.trim(), 16) != Ok(0) {
        return Err("coredump_filter readback != 0; refusing to serve".into());
    }
    prctl::set_dumpable(false).map_err(|e| format!("set_dumpable: {e}"))?;
    if prctl::get_dumpable() != Ok(false) {
        return Err("dumpable readback != 0; refusing to serve".into());
    }
    prctl::set_no_new_privileges(true).map_err(|e| format!("set_no_new_privileges: {e}"))?;
    eprintln!("dumpable_ok coredump_filter=0");

    let cfg = parse_args()?;
    let uid = nix::unistd::getuid().as_raw();
    if uid == 0 {
        return Err("refusing to run as root; use the dedicated broker uid".into());
    }
    if uid != cfg.expect_uid {
        return Err(format!(
            "uid {uid} != expected broker uid {}",
            cfg.expect_uid
        ));
    }
    std::fs::create_dir_all(&cfg.runtime_dir).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&cfg.runtime_dir, std::fs::Permissions::from_mode(0o750))
        .map_err(|e| e.to_string())?;

    // Seeds arrive on stdin (systemd LoadCredential / OpenBao agent
    // fd in production, ephemeral pipe in CI) — never argv, env or
    // a key file. Exactly 4x32 bytes: identity, audit, release, tlog.
    let mut seeds = [0u8; 128];
    std::io::stdin()
        .read_exact(&mut seeds)
        .map_err(|e| format!("seed read: {e}"))?;
    if seeds.iter().all(|b| *b == 0) {
        return Err("all-zero seeds refused".into());
    }
    let keys = KeyPage::new(&seeds)?;
    seeds.zeroize();

    // Monotone epoch, checksummed, fsynced; corrupt state refuses.
    let epoch_path = cfg.runtime_dir.join("epoch.bin");
    let mut epoch_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&epoch_path)
        .map_err(|e| e.to_string())?;
    let mut rec = [0u8; 16];
    let n = epoch_file.read(&mut rec).map_err(|e| e.to_string())?;
    let epoch = if n == 0 {
        cfg.initial_epoch
    } else if n == 16 && sha256(&rec[..8])[..8] == rec[8..] {
        u64::from_be_bytes(rec[..8].try_into().unwrap())
    } else {
        return Err("epoch state corrupt; refusing to start (fail-closed)".into());
    };
    let limits: BTreeMap<&str, u32> = [
        ("identity", 3000),
        ("audit", 60),
        ("release", 5),
        ("transparency", 60),
        ("admin", 10),
    ]
    .into_iter()
    .collect();
    let breakers = Zone::ALL
        .iter()
        .map(|z| {
            (
                z.name(),
                Breaker::new(cfg.breaker_max.unwrap_or(limits[z.name()])),
            )
        })
        .collect();
    let mut broker = Broker {
        keys,
        epoch,
        epoch_file,
        breakers,
    };
    broker.persist_epoch().map_err(|e| e.to_string())?;

    let mut listeners = Vec::new();
    for zone in Zone::ALL {
        let path = cfg.runtime_dir.join(format!("{}.sock", zone.name()));
        if let Ok(md) = std::fs::metadata(&path) {
            if md.file_type().is_socket() {
                let _ = std::fs::remove_file(&path);
            } else {
                return Err(format!("{} exists and is not a socket", path.display()));
            }
        }
        let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))
            .map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        listeners.push((zone, listener));
    }

    println!(
        "READY epoch={} identity={} audit={} release={} transparency={}",
        broker.epoch,
        hex(&broker.keys.pubkey(0)),
        hex(&broker.keys.pubkey(1)),
        hex(&broker.keys.pubkey(2)),
        hex(&broker.keys.pubkey(3)),
    );
    std::io::stdout().flush().map_err(|e| e.to_string())?;

    lockdown(&cfg.runtime_dir)?;

    loop {
        let mut served = false;
        for (zone, listener) in &listeners {
            match listener.accept() {
                Ok((stream, _)) => {
                    served = true;
                    let allowed = cfg
                        .peer_uid
                        .get(zone.name())
                        .copied()
                        .unwrap_or(cfg.expect_uid);
                    handle(&mut broker, *zone, allowed, stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => eprintln!("accept {}: {e}", zone.name()),
            }
        }
        if !served {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
