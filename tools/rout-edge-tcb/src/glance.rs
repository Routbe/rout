//! OpenStack Glance image-record validation with a strict JSON
//! subset parser (no serde in the edge TCB): one flat object,
//! string/unsigned/bool/null values, one nested flat string
//! object for `properties`. Duplicate keys, unknown top-level
//! keys, escapes beyond \" \\ \/ \b \f \n \r \t \u00XX-ASCII,
//! floats, negatives and trailing bytes all refuse.
//!
//! Policy: disk_format=raw only (qcow2/vmdk/etc. would break
//! dm-verity block addressing), container_format=bare,
//! visibility=private, protected=true, checksum is SHA-256 hex
//! (Glance `checksum` is MD5 historically; the SHA-256 lives in
//! properties.rout_sha256 and is what we check -- a present MD5
//! `checksum` field is refused so nobody mistakes it for the
//! integrity anchor).
use crate::{hex32, refuse, R};

pub const MAX_GLANCE_BYTES: usize = 64 * 1024;
pub const MAX_KEYS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlanceImage {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub verity_root: [u8; 32],
    pub fs: crate::fsimg::FsType,
    pub epoch: u64,
    pub min_ram_mib: u64,
    pub min_disk_gib: u64,
}

#[derive(Debug, Clone, PartialEq)]
enum Val {
    S(String),
    U(u64),
    B(bool),
    Null,
    Obj(Vec<(String, String)>),
}

struct P<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn eat(&mut self, c: u8) -> R<()> {
        self.ws();
        if self.pos < self.b.len() && self.b[self.pos] == c {
            self.pos += 1;
            Ok(())
        } else {
            refuse("glance json syntax")
        }
    }
    fn string(&mut self) -> R<String> {
        self.ws();
        if self.pos >= self.b.len() || self.b[self.pos] != b'"' {
            return refuse("glance json string expected");
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            if self.pos >= self.b.len() || out.len() > 4096 {
                return refuse("glance json string unterminated/long");
            }
            let c = self.b[self.pos];
            self.pos += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.b.len() {
                        return refuse("glance json escape");
                    }
                    let e = self.b[self.pos];
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.b.len() {
                                return refuse("glance json \\u escape");
                            }
                            let mut v = 0u32;
                            for i in 0..4 {
                                let d = crate::hex_val(self.b[self.pos + i].to_ascii_lowercase())
                                    .ok_or(crate::Refused("glance json \\u hex"))?;
                                v = v * 16 + d as u32;
                            }
                            self.pos += 4;
                            if v == 0 || v > 0x7f {
                                return refuse("glance json \\u non-ascii refused");
                            }
                            out.push(char::from_u32(v).unwrap());
                        }
                        _ => return refuse("glance json escape unknown"),
                    }
                }
                0x20..=0x7e => out.push(c as char),
                _ => return refuse("glance json string byte refused"),
            }
        }
    }
    fn value(&mut self, nested: bool) -> R<Val> {
        self.ws();
        if self.pos >= self.b.len() {
            return refuse("glance json value missing");
        }
        match self.b[self.pos] {
            b'"' => Ok(Val::S(self.string()?)),
            b'0'..=b'9' => {
                let start = self.pos;
                let mut v: u64 = 0;
                while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                    v = v
                        .checked_mul(10)
                        .and_then(|x| x.checked_add((self.b[self.pos] - b'0') as u64))
                        .ok_or(crate::Refused("glance json number overflow"))?;
                    self.pos += 1;
                }
                if self.pos - start > 1 && self.b[start] == b'0' {
                    return refuse("glance json leading zero");
                }
                if self.pos < self.b.len()
                    && matches!(self.b[self.pos], b'.' | b'e' | b'E' | b'-' | b'+')
                {
                    return refuse("glance json non-integer refused");
                }
                Ok(Val::U(v))
            }
            b't' if self.b[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Val::B(true))
            }
            b'f' if self.b[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Val::B(false))
            }
            b'n' if self.b[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Val::Null)
            }
            b'{' if !nested => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.ws();
                if self.pos < self.b.len() && self.b[self.pos] == b'}' {
                    self.pos += 1;
                    return Ok(Val::Obj(pairs));
                }
                loop {
                    if pairs.len() >= MAX_KEYS {
                        return refuse("glance properties too many keys");
                    }
                    let k = self.string()?;
                    self.eat(b':')?;
                    let v = self.string()?;
                    if pairs.iter().any(|(ek, _)| *ek == k) {
                        return refuse("glance duplicate property key");
                    }
                    pairs.push((k, v));
                    self.ws();
                    if self.pos < self.b.len() && self.b[self.pos] == b',' {
                        self.pos += 1;
                    } else {
                        self.eat(b'}')?;
                        return Ok(Val::Obj(pairs));
                    }
                }
            }
            _ => refuse("glance json value refused"),
        }
    }
}

fn get<'a>(pairs: &'a [(String, Val)], key: &str) -> Option<&'a Val> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}
fn get_s<'a>(pairs: &'a [(String, Val)], key: &str) -> R<&'a str> {
    match get(pairs, key) {
        Some(Val::S(s)) => Ok(s),
        _ => refuse("glance field missing/not string"),
    }
}
fn get_u(pairs: &[(String, Val)], key: &str) -> R<u64> {
    match get(pairs, key) {
        Some(Val::U(v)) => Ok(*v),
        _ => refuse("glance field missing/not unsigned"),
    }
}

const TOP_KEYS: &[&str] = &[
    "id",
    "name",
    "status",
    "visibility",
    "protected",
    "disk_format",
    "container_format",
    "size",
    "min_ram",
    "min_disk",
    "properties",
    "created_at",
    "updated_at",
    "owner",
];

pub fn parse_glance(bytes: &[u8]) -> R<GlanceImage> {
    if bytes.is_empty() || bytes.len() > MAX_GLANCE_BYTES {
        return refuse("glance record size");
    }
    let mut p = P { b: bytes, pos: 0 };
    p.eat(b'{')?;
    let mut pairs: Vec<(String, Val)> = Vec::new();
    p.ws();
    if p.pos < p.b.len() && p.b[p.pos] == b'}' {
        return refuse("glance record empty");
    }
    loop {
        if pairs.len() >= MAX_KEYS {
            return refuse("glance too many keys");
        }
        let k = p.string()?;
        if !TOP_KEYS.contains(&k.as_str()) {
            return refuse("glance unknown top-level key refused");
        }
        if pairs.iter().any(|(ek, _)| *ek == k) {
            return refuse("glance duplicate key");
        }
        p.eat(b':')?;
        let v = p.value(false)?;
        pairs.push((k, v));
        p.ws();
        if p.pos < p.b.len() && p.b[p.pos] == b',' {
            p.pos += 1;
        } else {
            p.eat(b'}')?;
            break;
        }
    }
    p.ws();
    if p.pos != p.b.len() {
        return refuse("glance trailing bytes");
    }

    let id = get_s(&pairs, "id")?.to_string();
    if !valid_uuid(&id) {
        return refuse("glance id not a uuid");
    }
    let name = get_s(&pairs, "name")?.to_string();
    if name.is_empty() || name.len() > 128 || !name.bytes().all(|c| (0x21..=0x7e).contains(&c)) {
        return refuse("glance name not canonical");
    }
    if get_s(&pairs, "status")? != "active" {
        return refuse("glance status must be active");
    }
    if get_s(&pairs, "visibility")? != "private" {
        return refuse("glance visibility must be private");
    }
    if get(&pairs, "protected") != Some(&Val::B(true)) {
        return refuse("glance protected must be true");
    }
    if get_s(&pairs, "disk_format")? != "raw" {
        return refuse("glance disk_format must be raw (verity addressing)");
    }
    if get_s(&pairs, "container_format")? != "bare" {
        return refuse("glance container_format must be bare");
    }
    let size = get_u(&pairs, "size")?;
    if size == 0 || size % 4096 != 0 || size > (1 << 36) {
        return refuse("glance size range/alignment");
    }
    let min_ram_mib = get_u(&pairs, "min_ram")?;
    let min_disk_gib = get_u(&pairs, "min_disk")?;
    if min_ram_mib == 0 || min_ram_mib > 8192 {
        return refuse("glance min_ram range (edge node <=8GiB)");
    }
    if min_disk_gib == 0 || min_disk_gib > 256 {
        return refuse("glance min_disk range");
    }
    let props = match get(&pairs, "properties") {
        Some(Val::Obj(o)) => o.clone(),
        _ => return refuse("glance properties missing"),
    };
    let prop = |k: &str| -> R<&str> {
        props
            .iter()
            .find(|(ek, _)| ek == k)
            .map(|(_, v)| v.as_str())
            .ok_or(crate::Refused("glance property missing"))
    };
    for (k, _) in &props {
        if !matches!(
            k.as_str(),
            "rout_sha256" | "rout_verity_root" | "rout_fs" | "rout_epoch" | "rout_generation"
        ) {
            return refuse("glance unknown rout property refused");
        }
    }
    let sha256 = hex32(prop("rout_sha256")?.as_bytes())
        .ok_or(crate::Refused("glance rout_sha256 not hex64"))?;
    let verity_root = hex32(prop("rout_verity_root")?.as_bytes())
        .ok_or(crate::Refused("glance rout_verity_root not hex64"))?;
    let fs = match prop("rout_fs")? {
        "erofs" => crate::fsimg::FsType::Erofs,
        "squashfs" => crate::fsimg::FsType::Squashfs,
        _ => return refuse("glance rout_fs must be erofs|squashfs"),
    };
    let epoch_s = prop("rout_epoch")?;
    if epoch_s.is_empty()
        || epoch_s.len() > 19
        || !epoch_s.bytes().all(|c| c.is_ascii_digit())
        || (epoch_s.len() > 1 && epoch_s.starts_with('0'))
    {
        return refuse("glance rout_epoch not canonical decimal");
    }
    let epoch: u64 = epoch_s
        .parse()
        .map_err(|_| crate::Refused("glance rout_epoch overflow"))?;
    if epoch == 0 {
        return refuse("glance rout_epoch zero");
    }
    Ok(GlanceImage {
        id,
        name,
        size,
        sha256,
        verity_root,
        fs,
        epoch,
        min_ram_mib,
        min_disk_gib,
    })
}

pub fn valid_uuid(s: &str) -> bool {
    valid_uuid_bytes(s.as_bytes())
}

pub fn valid_uuid_bytes(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if crate::hex_val(c).is_none() {
                    return false;
                }
            }
        }
    }
    true
}
