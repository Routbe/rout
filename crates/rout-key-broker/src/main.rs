//! rout-key-broker: holds zone signing keys and kr2 AEAD material
//! in locked, non-dumpable memory and answers typed domain RPC
//! only, one Unix socket per trust zone, peer-uid checked via
//! SO_PEERCRED, binary canonical length-prefixed frame v2
//! (src/ipc.rs, no JSON, 128 KiB frame cap).
//!
//! There is deliberately no generic-sign, key-export, unwrap or
//! generic seal/open operation: a fully compromised caller in one
//! zone can at most obtain rate-limited typed results of that
//! zone's own domain (signatures over canonical statements, or
//! kr2 seal/open for allowlisted slots), bound to the current
//! monotone epoch. Kr2 nonces are drawn from the OS CSPRNG inside
//! the broker; no schema field exists for material or a nonce.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use rout_key_broker::blind::Norm;
use rout_key_broker::ipc::*;
use rout_key_broker::kr2::{Kid, Kr2Context, Padding};
use rout_key_broker::*;
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// Pure breaker state machine (no clock/I/O) so Kani proves
/// the exact production transitions; wrapper adds the clock.
struct BreakerCore {
    limit: u32,
    count: u32,
    tripped: bool,
}

impl BreakerCore {
    /// Fixed-window cap; tripping locks until epoch advance
    /// or restart, never auto-resets.
    fn charge(&mut self, window_expired: bool) -> Result<(), u8> {
        if self.tripped {
            return Err(STATUS_BREAKER);
        }
        if window_expired {
            self.count = 0;
        }
        // Checked: wrapping at limit=u32::MAX would never
        // trip (Kani-proven); overflow trips instead.
        match self.count.checked_add(1) {
            Some(count) => self.count = count,
            None => {
                self.tripped = true;
                return Err(STATUS_BREAKER);
            }
        }
        if self.count > self.limit {
            self.tripped = true;
            return Err(STATUS_BREAKER);
        }
        Ok(())
    }
}

struct Breaker {
    core: BreakerCore,
    window_start: Instant,
}

impl Breaker {
    fn new(limit: u32) -> Self {
        Self {
            core: BreakerCore {
                limit,
                count: 0,
                tripped: false,
            },
            window_start: Instant::now(),
        }
    }
    fn charge(&mut self) -> Result<(), u8> {
        let expired = self.window_start.elapsed() > Duration::from_secs(60);
        if expired && !self.core.tripped {
            self.window_start = Instant::now();
        }
        let was_tripped = self.core.tripped;
        let result = self.core.charge(expired);
        if !was_tripped && self.core.tripped {
            eprintln!("breaker tripped: zone locked until epoch advance");
        }
        result
    }
}

/// Epoch advance: forward 1..=1_000_000, never wraps.
fn epoch_advance_ok(epoch: u64, new: u64) -> bool {
    match new.checked_sub(epoch) {
        Some(step) => (1..=1_000_000).contains(&step),
        None => false,
    }
}

/// Expiry window [now-300, now+86400], checked (payload
/// expiry near u64::MAX refuses, never overflow-panics).
fn identity_expiry_ok(expiry: u64, now: u64) -> bool {
    let not_stale = expiry
        .checked_add(300)
        .map(|deadline| deadline >= now)
        .unwrap_or(false);
    let not_far = now
        .checked_add(86_400)
        .map(|deadline| expiry <= deadline)
        .unwrap_or(false);
    not_stale && not_far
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

/// Key page: page-aligned, mlock'ed (never swapped), excluded
/// from core dumps, zeroized on drop. The whole provisioning
/// secret blob (4 signing seeds, then kr2 slot materials) lives
/// only here; a SigningKey is materialised per operation and
/// dropped (zeroize feature) immediately after signing, and kr2
/// material is lent to the AEAD as a slice of this page, never
/// copied out.
struct KeyPage {
    buf: Vec<u8>,
    offset: usize,
    _lock: region::LockGuard,
}

impl KeyPage {
    fn new(secret: &[u8]) -> Result<Self, String> {
        let pages = secret.len().div_ceil(4096).max(1);
        let mut buf = vec![0u8; pages * 4096 + 4096];
        let addr = buf.as_mut_ptr() as usize;
        let offset = (4096 - addr % 4096) % 4096;
        buf[offset..offset + secret.len()].copy_from_slice(secret);
        // mlock via region's safe API (the nix mlock wrapper is
        // not callable from safe code). MADV_DONTDUMP has
        // no safe wrapper; coredump_filter=0 at startup excludes
        // every mapping from core dumps, a superset of DONTDUMP on
        // this page, on top of PR_SET_DUMPABLE=0.
        let lock = region::lock(buf.as_ptr().wrapping_add(offset), pages * 4096)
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
    fn material(&self, at: (usize, usize)) -> &[u8] {
        &self.buf[self.offset + at.0..self.offset + at.0 + at.1]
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

enum SlotKind {
    Free {
        aad_prefix: String,
    },
    Context {
        padding: Padding,
        schema_ver: u32,
        table: String,
        column: String,
    },
    /// Legacy pepper dual-lookup; the slot purpose IS the
    /// allowlisted legacy label, no extra template to mismatch.
    Pepper,
    /// Blind index; table/column/normalization are fixed here,
    /// the caller supplies only the value.
    Blind {
        table: String,
        column: String,
        norm: Norm,
    },
}

/// One allowlisted kr2 slot from the provisioning bundle. The
/// caller names the slot; purpose and context template / AAD
/// prefix must match exactly or the op refuses (allowlist status)
/// before any crypto. Material is (offset, len) into the key
/// page secret blob, never stored outside it.
struct Slot {
    name: String,
    purpose: String,
    kind: SlotKind,
    current_kid: Kid,
    current: (usize, usize),
    previous: Option<(usize, usize)>,
}

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.at + n > self.buf.len() {
            return Err("provisioning bundle truncated".into());
        }
        let out = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn lp(&mut self, cap: usize) -> Result<&'a [u8], String> {
        let len = u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize;
        if len > cap {
            return Err("provisioning field over cap".into());
        }
        self.take(len)
    }
    fn text(&mut self, cap: usize) -> Result<String, String> {
        let s = std::str::from_utf8(self.lp(cap)?).map_err(|_| "provisioning text not utf-8")?;
        if s.is_empty() || s.contains('\0') {
            return Err("provisioning text empty or NUL".into());
        }
        Ok(s.to_string())
    }
}

/// Provisioning bundle on stdin (systemd LoadCredential / OpenBao
/// agent fd in production, ephemeral pipe in CI), binary canonical
/// length-prefixed, never argv/env/a key file:
///
/// ```text
/// u32be(len) || "RKB2PROV" || lp(signing_seeds[128]) || u8(slots)
/// per slot: lp(name) lp(purpose) u8(kind) u8(current_kid)
///           lp(current_material) lp(previous_material)
///           free:    lp(aad_prefix)
///           context: u8(padding) u32be(schema_ver) lp(table) lp(column)
///           pepper:  (purpose is the allowlisted legacy label)
///           blind:   lp(table) lp(column) u8(normalization)
/// ```
///
/// Exact consumption plus EOF, caps on every field, duplicate
/// slot names and kid/material shape mismatches refuse
/// startup. Returns the secret blob (seeds || materials) for the
/// key page and the slot metadata; the bundle buffer is zeroized.
fn read_provisioning() -> Result<(Vec<u8>, Vec<Slot>), String> {
    let mut stdin = std::io::stdin();
    let mut prefix = [0u8; 4];
    stdin
        .read_exact(&mut prefix)
        .map_err(|e| format!("provisioning read: {e}"))?;
    let len = u32::from_be_bytes(prefix) as usize;
    if !(16..=262_144).contains(&len) {
        return Err("provisioning bundle length out of bounds".into());
    }
    let mut body = vec![0u8; len];
    stdin
        .read_exact(&mut body)
        .map_err(|e| format!("provisioning read: {e}"))?;
    let mut extra = [0u8; 1];
    if stdin.read(&mut extra).map_err(|e| e.to_string())? != 0 {
        body.zeroize();
        return Err("provisioning bundle has trailing bytes".into());
    }
    let parsed = parse_provisioning(&body);
    body.zeroize();
    parsed
}

fn parse_provisioning(body: &[u8]) -> Result<(Vec<u8>, Vec<Slot>), String> {
    let mut cur = Cursor { buf: body, at: 0 };
    if cur.take(8)? != b"RKB2PROV" {
        return Err("provisioning magic mismatch".into());
    }
    let seeds = cur.lp(128)?;
    if seeds.len() != 128 || seeds.chunks(32).any(|s| s.iter().all(|b| *b == 0)) {
        return Err("signing seeds must be 4 non-zero 32-byte seeds".into());
    }
    let mut secret = seeds.to_vec();
    let count = cur.u8()? as usize;
    if count > 16 {
        return Err("too many kr2 slots".into());
    }
    let mut slots: Vec<Slot> = Vec::new();
    for _ in 0..count {
        let name = cur.text(128)?;
        let purpose = cur.text(256)?;
        let kind_byte = cur.u8()?;
        let current_kid = Kid::from_byte(cur.u8()?).map_err(|e| e.to_string())?;
        let current = cur.lp(512)?.to_vec();
        let previous = cur.lp(512)?.to_vec();
        if !(32..=512).contains(&current.len())
            || current.iter().all(|b| *b == 0)
            || (!previous.is_empty() && !(32..=512).contains(&previous.len()))
            || previous.iter().all(|b| *b == 0) && !previous.is_empty()
            || (current_kid == Kid::V2) == previous.is_empty()
            || current == previous
            || slots.iter().any(|s: &Slot| s.name == name)
        {
            return Err(format!("kr2 slot {name}: material/kid shape invalid"));
        }
        // Material may repeat across slots (free-form -> context
        // migration of one column keeps one material): purpose
        // derivation plus distinct AAD domains separate the
        // oracles, and each slot template still allowlists its
        // own binding. Within a slot current != previous (above).
        let current_at = (secret.len(), current.len());
        secret.extend_from_slice(&current);
        let previous_at = if previous.is_empty() {
            None
        } else {
            let at = (secret.len(), previous.len());
            secret.extend_from_slice(&previous);
            Some(at)
        };
        let kind = match kind_byte {
            1 => SlotKind::Free {
                aad_prefix: cur.text(256)?,
            },
            2 => {
                let padding = Padding::from_byte(cur.u8()?).map_err(|e| e.to_string())?;
                let schema_ver = u32::from_be_bytes(cur.take(4)?.try_into().unwrap());
                if schema_ver == 0 {
                    return Err(format!("kr2 slot {name}: schema_ver 0"));
                }
                SlotKind::Context {
                    padding,
                    schema_ver,
                    table: cur.text(256)?,
                    column: cur.text(256)?,
                }
            }
            3 => SlotKind::Pepper,
            4 => SlotKind::Blind {
                table: cur.text(256)?,
                column: cur.text(256)?,
                norm: Norm::from_byte(cur.u8()?).map_err(|e| e.to_string())?,
            },
            _ => return Err(format!("kr2 slot {name}: unknown kind")),
        };
        slots.push(Slot {
            name,
            purpose,
            kind,
            current_kid,
            current: current_at,
            previous: previous_at,
        });
    }
    if cur.at != body.len() {
        return Err("provisioning bundle trailing fields".into());
    }
    Ok((secret, slots))
}

struct Broker {
    keys: KeyPage,
    slots: Vec<Slot>,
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
            return (STATUS_EPOCH, vec![]); // stale/future: monotone gate
        }
        match opcode {
            OP_STATUS if p.is_empty() => {
                let b = &self.breakers[zone.name()];
                let mut out = self.epoch.to_be_bytes().to_vec();
                out.push(b.core.tripped as u8);
                out.extend_from_slice(&b.core.count.to_be_bytes());
                out.extend_from_slice(
                    &zone
                        .key_index()
                        .map(|i| self.keys.pubkey(i))
                        .unwrap_or([0; 32]),
                );
                (STATUS_OK, out)
            }
            OP_SIGN if zone != Zone::Kr2 => self.sign_typed(zone, p),
            OP_KR2_SEAL_FREE | OP_KR2_OPEN_FREE | OP_KR2_SEAL_CONTEXT | OP_KR2_OPEN_CONTEXT
                if zone == Zone::Kr2 =>
            {
                self.kr2_typed(opcode, p)
            }
            OP_BLIND_INDEX | OP_PEPPER_CANDIDATES if zone == Zone::Kr2 => {
                self.index_typed(opcode, p)
            }
            _ => (STATUS_UNKNOWN_OP, vec![]), // no other operation exists
        }
    }

    /// Typed kr2 seal/open. Schema first, allowlist second,
    /// breaker third, crypto last: probing with invalid schema or
    /// a non-allowlisted purpose/context never spends breaker
    /// budget and never reaches the AEAD; every allowlisted
    /// seal/open attempt (including tampered opens) does.
    fn kr2_typed(&mut self, opcode: u8, p: &[u8]) -> (u8, Vec<u8>) {
        let context_op = matches!(opcode, OP_KR2_SEAL_CONTEXT | OP_KR2_OPEN_CONTEXT);
        let seal_op = matches!(opcode, OP_KR2_SEAL_FREE | OP_KR2_SEAL_CONTEXT);
        let caps: &[usize] = match opcode {
            OP_KR2_SEAL_FREE => &[128, 256, 1024, 65_536],
            OP_KR2_OPEN_FREE => &[128, 256, 1024, 98_304, 64],
            OP_KR2_SEAL_CONTEXT => &[128, 256, 1, 4, 256, 256, 256, 256, 65_536],
            _ => &[128, 256, 1, 4, 256, 256, 256, 256, 98_304, 64],
        };
        let fields = match parse_fields(p, caps) {
            Ok(f) => f,
            Err(code) => return (code, vec![]),
        };
        let (slot_name, purpose) = match (text_field(fields[0]), text_field(fields[1])) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return (STATUS_INVALID, vec![]),
        };
        let Some(slot_idx) = self
            .slots
            .iter()
            .position(|s| s.name == slot_name && s.purpose == purpose)
        else {
            return (STATUS_ALLOWLIST, vec![]);
        };
        // Validate the typed binding against the slot template.
        let mut aad = "";
        let mut ctx_fields: Option<(Padding, Kr2Context)> = None;
        if context_op {
            let (Ok(padding), schema) = (
                Padding::from_byte(fields[2].first().copied().unwrap_or(0)),
                fields[3],
            ) else {
                return (STATUS_INVALID, vec![]);
            };
            if fields[2].len() != 1 || schema.len() != 4 {
                return (STATUS_INVALID, vec![]);
            }
            let schema_ver = u32::from_be_bytes(schema.try_into().unwrap());
            let texts: Result<Vec<&str>, u8> = fields[4..8].iter().map(|f| text_field(f)).collect();
            let Ok(texts) = texts else {
                return (STATUS_INVALID, vec![]);
            };
            let slot = &self.slots[slot_idx];
            let SlotKind::Context {
                padding: want_padding,
                schema_ver: want_schema,
                table,
                column,
            } = &slot.kind
            else {
                return (STATUS_ALLOWLIST, vec![]);
            };
            if padding != *want_padding
                || schema_ver != *want_schema
                || texts[0] != table
                || texts[1] != column
            {
                return (STATUS_ALLOWLIST, vec![]);
            }
            ctx_fields = Some((
                padding,
                Kr2Context {
                    schema_ver,
                    table: texts[0],
                    column: texts[1],
                    row_id: texts[2],
                    subject_id: texts[3],
                    purpose,
                },
            ));
        } else {
            let Ok(a) = text_field(fields[2]) else {
                return (STATUS_INVALID, vec![]);
            };
            aad = a;
            let SlotKind::Free { aad_prefix } = &self.slots[slot_idx].kind else {
                return (STATUS_ALLOWLIST, vec![]);
            };
            if !aad.starts_with(aad_prefix.as_str()) {
                return (STATUS_ALLOWLIST, vec![]);
            }
        }
        if let Err(code) = self.breakers.get_mut("kr2").unwrap().charge() {
            return (code, vec![]);
        }
        let slot = &self.slots[slot_idx];
        if seal_op {
            let plaintext = match std::str::from_utf8(fields[fields.len() - 1]) {
                Ok(t) => t,
                Err(_) => return (STATUS_INVALID, vec![]),
            };
            let material = self.keys.material(slot.current);
            let sealed = match &ctx_fields {
                Some((padding, ctx)) => kr2::seal_context(
                    material,
                    slot.current_kid,
                    purpose,
                    *padding,
                    ctx,
                    plaintext,
                ),
                None => kr2::seal_free_form(material, slot.current_kid, purpose, aad, plaintext),
            };
            return match sealed {
                Ok(sealed) => (
                    STATUS_OK,
                    encode_fields(&[
                        sealed.kid.as_str().as_bytes(),
                        sealed.ciphertext.as_bytes(),
                        sealed.iv.as_bytes(),
                    ]),
                ),
                Err(_) => (STATUS_INTERNAL, vec![]),
            };
        }
        let (ciphertext, iv) = match (
            text_field(fields[fields.len() - 2]),
            text_field(fields[fields.len() - 1]),
        ) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return (STATUS_INVALID, vec![]),
        };
        // Kid selects the material slot; unknown/relabeled kid is a
        // crypto mismatch, never try-all-keys.
        let kid = if ciphertext.starts_with("kr2.v1.s1.") {
            Kid::V1
        } else if ciphertext.starts_with("kr2.v2.s1.") {
            Kid::V2
        } else {
            return (STATUS_CRYPTO_MISMATCH, vec![]);
        };
        let material_at = if kid == slot.current_kid {
            Some(slot.current)
        } else if kid == Kid::V1 {
            slot.previous
        } else {
            None
        };
        let Some(material_at) = material_at else {
            return (STATUS_CRYPTO_MISMATCH, vec![]);
        };
        let material = self.keys.material(material_at);
        let opened = match &ctx_fields {
            Some((padding, ctx)) => {
                kr2::open_context(material, kid, purpose, *padding, ctx, ciphertext, iv)
            }
            None => kr2::open_free_form(material, kid, purpose, aad, ciphertext, iv),
        };
        match opened {
            Ok(plaintext) => (
                STATUS_OK,
                encode_fields(&[
                    kid.as_str().as_bytes(),
                    plaintext.as_bytes(),
                    &[(kid != slot.current_kid) as u8],
                ]),
            ),
            Err(_) => (STATUS_CRYPTO_MISMATCH, vec![]),
        }
    }

    /// Typed blind-index / pepper-candidates. Same order as kr2:
    /// schema, allowlist, breaker, crypto. The dedicated "index"
    /// breaker (600/min default) is tighter than seal/open
    /// because a deterministic index over low-entropy values is
    /// a dictionary oracle; spending seal budget must not buy
    /// index guesses and vice versa. Response fields:
    /// blind = [kid, index32]; pepper = [kid, hash32] pairs,
    /// current first (one field pair per candidate).
    fn index_typed(&mut self, opcode: u8, p: &[u8]) -> (u8, Vec<u8>) {
        // [slot, purpose, value] for both ops. There is no field
        // for label/table/column/norm/material: the slot fixes
        // them, so nothing caller-supplied can rebind the oracle.
        let fields = match parse_fields(p, &[128, 256, 1024]) {
            Ok(f) => f,
            Err(code) => return (code, vec![]),
        };
        let (Ok(slot_name), Ok(purpose), Ok(value)) = (
            text_field(fields[0]),
            text_field(fields[1]),
            text_field(fields[2]),
        ) else {
            return (STATUS_INVALID, vec![]);
        };
        let Some(slot_idx) = self
            .slots
            .iter()
            .position(|s| s.name == slot_name && s.purpose == purpose)
        else {
            return (STATUS_ALLOWLIST, vec![]);
        };
        // Kind must match the opcode exactly: a seal slot cannot
        // be probed as an index oracle with the same material.
        let kind_ok = matches!(
            (opcode, &self.slots[slot_idx].kind),
            (OP_BLIND_INDEX, SlotKind::Blind { .. }) | (OP_PEPPER_CANDIDATES, SlotKind::Pepper)
        );
        if !kind_ok {
            return (STATUS_ALLOWLIST, vec![]);
        }
        if let Err(code) = self.breakers.get_mut("index").unwrap().charge() {
            return (code, vec![]);
        }
        let slot = &self.slots[slot_idx];
        let result: Result<Vec<Vec<u8>>, &'static str> = match &slot.kind {
            SlotKind::Blind {
                table,
                column,
                norm,
            } => rout_key_broker::blind::blind_index(
                self.keys.material(slot.current),
                slot.current_kid,
                purpose,
                table,
                column,
                *norm,
                value,
            )
            .map(|index| {
                vec![
                    slot.current_kid.as_str().as_bytes().to_vec(),
                    index.to_vec(),
                ]
            }),
            SlotKind::Pepper => rout_key_broker::blind::pepper_candidates(
                self.keys.material(slot.current),
                slot.current_kid,
                slot.previous.map(|at| self.keys.material(at)),
                purpose,
                value,
            )
            .map(|cands| {
                cands
                    .iter()
                    .flat_map(|(kid, hash)| [kid.as_str().as_bytes().to_vec(), hash.to_vec()])
                    .collect()
            }),
            _ => unreachable!("kind checked above"),
        };
        match result {
            Ok(fields) => {
                let refs: Vec<&[u8]> = fields.iter().map(|f| f.as_slice()).collect();
                (STATUS_OK, encode_fields(&refs))
            }
            // Shape errors in the value are invalid, never a
            // crypto oracle distinguishing material states.
            Err(_) => (STATUS_INVALID, vec![]),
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
                if !(1..=4).contains(&audience) || !identity_expiry_ok(expiry, now) {
                    return (STATUS_INVALID, vec![]);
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
                    return (STATUS_INVALID, vec![]);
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
                    return (STATUS_INVALID, vec![]);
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
                    return (STATUS_INVALID, vec![]);
                }
                canon_checkpoint(self.epoch, size, p[8..40].try_into().unwrap())
            }
            (Zone::Admin, 8) => {
                // Admin zone holds no key; its only op advances the
                // monotone epoch (and thereby resets breakers).
                let new = u64::from_be_bytes(p.try_into().unwrap());
                if !epoch_advance_ok(self.epoch, new) {
                    return (STATUS_EPOCH_ADVANCE, vec![]);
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
                    b.core.tripped = false;
                    b.core.count = 0;
                    b.window_start = Instant::now();
                }
                return (STATUS_OK, self.epoch.to_be_bytes().to_vec());
            }
            _ => return (6, vec![]), // exact payload size per typed op
        };
        if let Err(code) = self.breakers.get_mut(zone.name()).unwrap().charge() {
            return (code, vec![]);
        }
        let sig = self.keys.sign(zone.key_index().unwrap(), &msg);
        (STATUS_OK, sig.to_vec())
    }
}

/// One bounded nonblocking connection. State machine:
/// Reading -> Writing -> Draining -> closed. Every state has an
/// absolute deadline; Reading/Draining also die on idle. A
/// stalled or drip-feeding peer therefore holds only its own
/// slot (counted against global/per-zone/per-peer caps) and can
/// never block another zone, another peer, or the accept loop:
/// the previous blocking handle() let one slowloris peer freeze
/// every zone for the full read timeout, repeatedly.
struct Conn {
    zone: Zone,
    peer_uid: u32,
    stream: UnixStream,
    assembler: FrameAssembler,
    out: Vec<u8>,
    out_pos: usize,
    state: ConnState,
    /// Monotonic ms at accept / at state entry for Writing.
    start_ms: u64,
    last_progress_ms: u64,
    drained: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Reading,
    Writing,
    Draining,
}

fn now_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

impl Conn {
    fn queue_response(&mut self, status: u8, payload: &[u8], now: u64) {
        self.out = encode_response(status, payload);
        self.out_pos = 0;
        self.state = ConnState::Writing;
        self.start_ms = now;
        self.last_progress_ms = now;
    }
    fn expired(&self, now: u64) -> bool {
        let absolute = match self.state {
            ConnState::Reading => READ_DEADLINE_MS,
            ConnState::Writing => WRITE_DEADLINE_MS,
            ConnState::Draining => DRAIN_DEADLINE_MS,
        };
        // Writing has no idle bound beyond its absolute bound:
        // a peer reading slowly but steadily is legitimate, a
        // peer not reading at all dies at WRITE_DEADLINE_MS.
        if self.state == ConnState::Writing {
            return now
                .checked_sub(self.start_ms)
                .map(|age| age >= absolute)
                .unwrap_or(false);
        }
        deadline_expired(now, self.start_ms, self.last_progress_ms, absolute)
    }
}

/// Accept one connection if the bounded table has room.
/// Returns true when a connection was accepted (served or
/// refused), false on WouldBlock. Over-limit and wrong-uid
/// peers are closed/refused immediately: queueing an answer for
/// an over-limit peer would itself consume the slot the limit
/// exists to bound.
fn accept_one(
    broker_start: Instant,
    zone: Zone,
    listener: &UnixListener,
    allowed_uid: u32,
    conns: &mut Vec<Conn>,
) -> bool {
    let (stream, _) = match listener.accept() {
        Ok(pair) => pair,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
        Err(e) => {
            eprintln!("accept {}: {e}", zone.name());
            return false;
        }
    };
    let peer_uid =
        match nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials) {
            Ok(cred) => cred.uid(),
            Err(_) => return true, // cannot identify peer: close, fail-closed
        };
    let zone_count = conns.iter().filter(|c| c.zone == zone).count();
    let peer_count = conns.iter().filter(|c| c.peer_uid == peer_uid).count();
    if conns.len() >= MAX_CONNS
        || zone_count >= MAX_CONNS_PER_ZONE
        || peer_count >= MAX_CONNS_PER_PEER
    {
        eprintln!(
            "conn limit: {} zone={} peer_uid={} global={} zone_n={} peer_n={} (closed, status {})",
            zone.name(),
            zone.name(),
            peer_uid,
            conns.len(),
            zone_count,
            peer_count,
            STATUS_BUSY
        );
        return true; // stream dropped: closed without dispatch
    }
    // O_NONBLOCK via fcntl (seccomp-allowlisted), NOT std
    // set_nonblocking: std uses ioctl FIONBIO, which the
    // allowlist deliberately does not carry. If this ever
    // fails the connection would block the loop, so refuse it.
    let fd = stream.as_raw_fd();
    let nonblocking = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFL).and_then(|flags| {
        let flags = nix::fcntl::OFlag::from_bits_truncate(flags) | nix::fcntl::OFlag::O_NONBLOCK;
        nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_SETFL(flags))
    });
    if let Err(e) = nonblocking {
        eprintln!("O_NONBLOCK failed on {}: {e}; closing", zone.name());
        return true;
    }
    let now = now_ms(broker_start);
    let mut conn = Conn {
        zone,
        peer_uid,
        stream,
        assembler: FrameAssembler::new(),
        out: Vec::new(),
        out_pos: 0,
        state: ConnState::Reading,
        start_ms: now,
        last_progress_ms: now,
        drained: 0,
    };
    if peer_uid != allowed_uid {
        eprintln!(
            "peer denied on {} socket: uid {} (allowed uid {})",
            zone.name(),
            peer_uid,
            allowed_uid
        );
        conn.queue_response(STATUS_PEER_DENIED, &[], now);
    }
    conns.push(conn);
    true
}

/// Advance every connection by at most one bounded read or
/// write. Returns true when any progress was made (the caller
/// sleeps only when a full pass made none, so stalled peers
/// cost one 1 ms poll pass, never a busy spin and never a block).
fn service_conns(broker: &mut Broker, conns: &mut Vec<Conn>, start: Instant) -> bool {
    let mut progress = false;
    let mut i = 0;
    while i < conns.len() {
        let now = now_ms(start);
        if conns[i].expired(now) {
            conns.remove(i);
            progress = true;
            continue;
        }
        let mut close = false;
        match conns[i].state {
            ConnState::Reading => {
                // Read at most the wanted bytes plus one probe
                // byte: trailing bytes already queued behind a
                // complete frame refuse framing, exactly as the
                // blocking peek did, without waiting for them.
                let want = conns[i]
                    .assembler
                    .wanted()
                    .saturating_add(1)
                    .min(READ_PER_PASS);
                let mut buf = vec![0u8; want];
                match conns[i].stream.read(&mut buf) {
                    Ok(0) => close = true, // peer vanished mid-frame
                    Ok(n) => {
                        progress = true;
                        conns[i].last_progress_ms = now;
                        match conns[i].assembler.feed(&buf[..n]) {
                            Ok(Some(req)) => {
                                let zone = conns[i].zone;
                                let (status, payload) =
                                    broker.dispatch(zone, req.opcode, req.epoch, &req.payload);
                                conns[i].queue_response(status, &payload, now);
                            }
                            Ok(None) => {}
                            Err(status) => conns[i].queue_response(status, &[], now),
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => close = true,
                }
            }
            ConnState::Writing => {
                let conn = &mut conns[i];
                match conn.stream.write(&conn.out[conn.out_pos..]) {
                    Ok(0) => close = true,
                    Ok(n) => {
                        progress = true;
                        conn.out_pos += n;
                        conn.last_progress_ms = now;
                        if conn.out_pos >= conn.out.len() {
                            // Half-close, then drain: closing with
                            // unread request bytes sends RST and
                            // can clobber the response.
                            let _ = conn.stream.shutdown(std::net::Shutdown::Write);
                            conn.state = ConnState::Draining;
                            conn.start_ms = now;
                            conn.last_progress_ms = now;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => close = true,
                }
            }
            ConnState::Draining => {
                let mut sink = [0u8; 4096];
                match conns[i].stream.read(&mut sink) {
                    Ok(0) => close = true,
                    Ok(n) => {
                        progress = true;
                        conns[i].drained += n;
                        if conns[i].drained > MAX_FRAME {
                            close = true;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => close = true,
                }
            }
        }
        if close {
            conns.remove(i);
            progress = true;
        } else {
            i += 1;
        }
    }
    progress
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
    nix::sys::prctl::set_dumpable(false).map_err(|e| format!("set_dumpable: {e}"))?;
    if nix::sys::prctl::get_dumpable() != Ok(false) {
        return Err("dumpable readback != 0; refusing to serve".into());
    }
    nix::sys::prctl::set_no_new_privs().map_err(|e| format!("set_no_new_privs: {e}"))?;
    if nix::sys::prctl::get_no_new_privs() != Ok(true) {
        return Err("no_new_privs readback != 1; refusing to serve".into());
    }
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

    // Provisioning bundle on stdin (see read_provisioning):
    // signing seeds + allowlisted kr2 slots, never argv/env/file.
    let (mut secret, slots) = read_provisioning()?;
    let keys = KeyPage::new(&secret)?;
    secret.zeroize();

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
        // Kr2 seal/open oracle budget: initial cap, needs a real
        // traffic number before activation like identity's.
        ("kr2", 3000),
        // Blind/pepper dictionary-oracle budget, deliberately
        // tighter than seal/open; needs a real lookup rate
        // before activation like the other caps.
        ("index", 600),
    ]
    .into_iter()
    .collect();
    let mut breakers: BTreeMap<&'static str, Breaker> = Zone::ALL
        .iter()
        .map(|z| {
            (
                z.name(),
                Breaker::new(cfg.breaker_max.unwrap_or(limits[z.name()])),
            )
        })
        .collect();
    breakers.insert(
        "index",
        Breaker::new(cfg.breaker_max.unwrap_or(limits["index"])),
    );
    let mut broker = Broker {
        keys,
        slots,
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
        "READY epoch={} identity={} audit={} release={} transparency={} kr2_slots={}",
        broker.epoch,
        hex(&broker.keys.pubkey(0)),
        hex(&broker.keys.pubkey(1)),
        hex(&broker.keys.pubkey(2)),
        hex(&broker.keys.pubkey(3)),
        broker.slots.len(),
    );
    std::io::stdout().flush().map_err(|e| e.to_string())?;

    lockdown(&cfg.runtime_dir)?;

    // Nonblocking bounded serve loop: accept at most
    // ACCEPT_PER_PASS per listener per pass (accept flood cannot
    // starve established conns), service each conn once per
    // pass, sleep 1 ms only when a full pass made no progress.
    let broker_start = Instant::now();
    let mut conns: Vec<Conn> = Vec::new();
    loop {
        let mut progress = false;
        for (zone, listener) in &listeners {
            let allowed = cfg
                .peer_uid
                .get(zone.name())
                .copied()
                .unwrap_or(cfg.expect_uid);
            for _ in 0..ACCEPT_PER_PASS {
                if accept_one(broker_start, *zone, listener, allowed, &mut conns) {
                    progress = true;
                } else {
                    break;
                }
            }
        }
        if service_conns(&mut broker, &mut conns, broker_start) {
            progress = true;
        }
        if !progress {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[cfg(kani)]
mod kani_main_harnesses;
