//! Strict SPF (RFC 7208) evaluator with injected DNS — new isolated
//! component of this harness, NOT part of the #362 mail engine (which
//! explicitly leaves SPF/DMARC evaluation to the caller). It exists so
//! the SPF-bomb corpus runs against real evaluation logic with the
//! RFC limits enforced as hard counters, never as documentation:
//!
//! * at most 10 DNS-querying mechanisms/modifiers per evaluation
//!   (include, a, mx, ptr, exists, redirect) — the 11th is PermError;
//! * at most 2 void lookups (NXDOMAIN / no record) — the 3rd is PermError;
//! * include/redirect loops and depth are bounded by the lookup counter
//!   plus an explicit visited-set (a loop is PermError, not a hang);
//! * `ptr` is PermError (deprecated, RFC 7208 §5.5: SHOULD NOT use);
//! * macros are expanded with a hard output cap; unknown/invalid macro
//!   letters, unterminated `%{`, and `%` escapes outside `%% %_ %-` are
//!   PermError; macro expansion cannot inject mechanism separators
//!   because expansion happens after term splitting, per-term;
//! * multiple SPF records, unknown mechanisms, duplicate redirect,
//!   malformed CIDR, and terms after `all` that are DNS-querying still
//!   count toward syntax validation (whole record is parsed first).
//!
//! No network, no clock: DNS answers are supplied by the caller.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_DNS_LOOKUPS: usize = 10;
pub const MAX_VOID_LOOKUPS: usize = 2;
pub const MAX_RECORD_BYTES: usize = 4096;
pub const MAX_TERMS: usize = 64;
pub const MAX_MACRO_EXPANSION: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfResult {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    PermError,
    TempError,
}

#[derive(Debug, Clone, Default)]
pub struct DnsAnswers {
    pub txt: Vec<String>,
    pub a: Vec<Ipv4Addr>,
    pub aaaa: Vec<Ipv6Addr>,
    pub mx: Vec<String>,
    /// Simulated SERVFAIL for this name.
    pub servfail: bool,
}

pub type Dns = BTreeMap<String, DnsAnswers>;

#[derive(Default)]
struct Budget {
    lookups: usize,
    voids: usize,
}

impl Budget {
    fn dns(&mut self) -> Result<(), SpfResult> {
        self.lookups += 1;
        if self.lookups > MAX_DNS_LOOKUPS {
            return Err(SpfResult::PermError);
        }
        Ok(())
    }
    fn void(&mut self) -> Result<(), SpfResult> {
        self.voids += 1;
        if self.voids > MAX_VOID_LOOKUPS {
            return Err(SpfResult::PermError);
        }
        Ok(())
    }
}

struct Ctx<'a> {
    dns: &'a Dns,
    ip: IpAddr,
    sender: &'a str,
    helo: &'a str,
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && !d.starts_with('.')
        && !d.ends_with('.')
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// Expand SPF macros in a domain-spec. Only the RFC letters are legal.
fn expand_macros(spec: &str, ctx: &Ctx, domain: &str) -> Result<String, SpfResult> {
    let mut out = String::new();
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i] as char);
            i += 1;
            if out.len() > MAX_MACRO_EXPANSION {
                return Err(SpfResult::PermError);
            }
            continue;
        }
        match bytes.get(i + 1) {
            Some(b'%') => {
                out.push('%');
                i += 2;
            }
            Some(b'_') => {
                out.push(' ');
                i += 2;
            }
            Some(b'-') => {
                out.push_str("%20");
                i += 2;
            }
            Some(b'{') => {
                let close = spec[i + 2..]
                    .find('}')
                    .map(|p| i + 2 + p)
                    .ok_or(SpfResult::PermError)?;
                let inner = &spec[i + 2..close];
                let mut chars = inner.chars();
                let letter = chars.next().ok_or(SpfResult::PermError)?;
                let rest: String = chars.collect();
                // Transformers: optional digits, optional 'r', optional delimiters.
                let mut digits = String::new();
                let mut rest = rest.as_str();
                while let Some(c) = rest.chars().next() {
                    if c.is_ascii_digit() {
                        digits.push(c);
                        rest = &rest[1..];
                    } else {
                        break;
                    }
                }
                let reverse = rest.starts_with('r');
                if reverse {
                    rest = &rest[1..];
                }
                if !rest.bytes().all(|b| b"._-+,/=".contains(&b)) {
                    return Err(SpfResult::PermError);
                }
                let (sender_local, sender_domain) = ctx
                    .sender
                    .rsplit_once('@')
                    .unwrap_or(("", ctx.sender));
                let value: String = match letter.to_ascii_lowercase() {
                    's' => ctx.sender.to_string(),
                    'l' => sender_local.to_string(),
                    'o' => sender_domain.to_string(),
                    'd' => domain.to_string(),
                    'i' => match ctx.ip {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => v6
                            .segments()
                            .iter()
                            .map(|s| format!("{s:x}"))
                            .collect::<Vec<_>>()
                            .join("."),
                    },
                    'p' => return Err(SpfResult::PermError), // validated domain name: refuse
                    'v' => {
                        if ctx.ip.is_ipv4() {
                            "in-addr".into()
                        } else {
                            "ip6".into()
                        }
                    }
                    'h' => ctx.helo.to_string(),
                    'c' | 'r' | 't' => return Err(SpfResult::PermError), // exp-only letters
                    _ => return Err(SpfResult::PermError),
                };
                // Uppercase letter = URL-encode the expansion.
                let value = if letter.is_ascii_uppercase() {
                    value
                        .bytes()
                        .map(|b| {
                            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                                (b as char).to_string()
                            } else {
                                format!("%{b:02X}")
                            }
                        })
                        .collect::<String>()
                } else {
                    value
                };
                let delims: Vec<char> = if rest.is_empty() {
                    vec!['.']
                } else {
                    rest.chars().collect()
                };
                let mut parts: Vec<&str> = value
                    .split(|c| delims.contains(&c))
                    .filter(|p| !p.is_empty())
                    .collect();
                if reverse {
                    parts.reverse();
                }
                if let Ok(n) = digits.parse::<usize>() {
                    if n == 0 {
                        return Err(SpfResult::PermError);
                    }
                    if parts.len() > n {
                        parts = parts.split_off(parts.len() - n);
                    }
                }
                out.push_str(&parts.join("."));
                if out.len() > MAX_MACRO_EXPANSION {
                    return Err(SpfResult::PermError);
                }
                i = close + 1;
            }
            _ => return Err(SpfResult::PermError),
        }
    }
    Ok(out)
}

fn parse_cidr(s: &str, max: u8) -> Result<u8, SpfResult> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SpfResult::PermError);
    }
    let v: u8 = s.parse().map_err(|_| SpfResult::PermError)?;
    if v > max {
        return Err(SpfResult::PermError);
    }
    Ok(v)
}

fn ip4_match(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ip6_match(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix);
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Qual {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

impl Qual {
    fn result(self) -> SpfResult {
        match self {
            Qual::Pass => SpfResult::Pass,
            Qual::Fail => SpfResult::Fail,
            Qual::SoftFail => SpfResult::SoftFail,
            Qual::Neutral => SpfResult::Neutral,
        }
    }
}

/// Evaluate SPF for `ip` claiming `sender` at `domain`.
pub fn evaluate(dns: &Dns, ip: IpAddr, sender: &str, helo: &str, domain: &str) -> SpfResult {
    let ctx = Ctx {
        dns,
        ip,
        sender,
        helo,
    };
    let mut budget = Budget::default();
    let mut visited = BTreeSet::new();
    match eval_domain(&ctx, &mut budget, &mut visited, domain) {
        Ok(r) => r,
        Err(r) => r,
    }
}

fn eval_domain(
    ctx: &Ctx,
    budget: &mut Budget,
    visited: &mut BTreeSet<String>,
    domain: &str,
) -> Result<SpfResult, SpfResult> {
    let domain_lc = domain.to_ascii_lowercase();
    if !valid_domain(&domain_lc) {
        return Err(SpfResult::PermError);
    }
    if !visited.insert(domain_lc.clone()) {
        return Err(SpfResult::PermError); // include/redirect loop
    }
    let answers = ctx.dns.get(&domain_lc);
    if let Some(a) = answers {
        if a.servfail {
            return Err(SpfResult::TempError);
        }
    }
    let records: Vec<&str> = answers
        .map(|a| {
            a.txt
                .iter()
                .map(String::as_str)
                .filter(|t| {
                    let t = t.trim();
                    t == "v=spf1" || t.starts_with("v=spf1 ") || t.starts_with("v=spf1\t")
                })
                .collect()
        })
        .unwrap_or_default();
    if records.is_empty() {
        budget.void()?;
        return Ok(SpfResult::None);
    }
    if records.len() > 1 {
        return Err(SpfResult::PermError);
    }
    let record = records[0].trim();
    if record.len() > MAX_RECORD_BYTES {
        return Err(SpfResult::PermError);
    }
    let terms: Vec<&str> = record.split_whitespace().skip(1).collect();
    if terms.len() > MAX_TERMS {
        return Err(SpfResult::PermError);
    }
    // Whole-record syntax pass first: a bomb after `all` is still a bomb.
    let mut redirect: Option<String> = None;
    for term in &terms {
        validate_term(term, &mut redirect)?;
    }
    for term in &terms {
        if term.contains('=') && !term.contains(':') {
            continue; // modifier, handled after mechanisms
        }
        let (qual, body) = match term.as_bytes()[0] {
            b'+' => (Qual::Pass, &term[1..]),
            b'-' => (Qual::Fail, &term[1..]),
            b'~' => (Qual::SoftFail, &term[1..]),
            b'?' => (Qual::Neutral, &term[1..]),
            _ => (Qual::Pass, *term),
        };
        let (mech, arg) = match body.split_once(':') {
            Some((m, a)) => (m, Some(a)),
            // a/24, mx/24//64: mechanism name ends at the first '/'.
            None => match body.split_once('/') {
                Some((m, rest)) => (m, Some(&body[m.len()..])),
                None => (body, None),
            },
        };
        let _ = arg;
        let matched = match mech.to_ascii_lowercase().as_str() {
            "all" => true,
            "ip4" => {
                let arg = arg.ok_or(SpfResult::PermError)?;
                let (addr, prefix) = split_prefix(arg, 32)?;
                let net: Ipv4Addr = addr.parse().map_err(|_| SpfResult::PermError)?;
                matches!(ctx.ip, IpAddr::V4(v4) if ip4_match(v4, net, prefix))
            }
            "ip6" => {
                let arg = arg.ok_or(SpfResult::PermError)?;
                let (addr, prefix) = split_prefix(arg, 128)?;
                let net: Ipv6Addr = addr.parse().map_err(|_| SpfResult::PermError)?;
                matches!(ctx.ip, IpAddr::V6(v6) if ip6_match(v6, net, prefix))
            }
            "a" => {
                budget.dns()?;
                let target = target_domain(arg, ctx, &domain_lc)?;
                addr_match(ctx, budget, &target, arg)?
            }
            "mx" => {
                budget.dns()?;
                let target = target_domain(arg, ctx, &domain_lc)?;
                let hosts = match ctx.dns.get(&target) {
                    Some(a) if a.servfail => return Err(SpfResult::TempError),
                    Some(a) if !a.mx.is_empty() => a.mx.clone(),
                    _ => {
                        budget.void()?;
                        Vec::new()
                    }
                };
                if hosts.len() > 10 {
                    return Err(SpfResult::PermError);
                }
                let mut m = false;
                for host in &hosts {
                    budget.dns()?; // each MX address lookup counts
                    if addr_match(ctx, budget, &host.to_ascii_lowercase(), arg)? {
                        m = true;
                        break;
                    }
                }
                m
            }
            "include" => {
                budget.dns()?;
                let arg = arg.ok_or(SpfResult::PermError)?;
                let target = expand_macros(arg, ctx, &domain_lc)?.to_ascii_lowercase();
                match eval_domain(ctx, budget, visited, &target)? {
                    SpfResult::Pass => true,
                    SpfResult::None => return Err(SpfResult::PermError),
                    SpfResult::PermError => return Err(SpfResult::PermError),
                    SpfResult::TempError => return Err(SpfResult::TempError),
                    _ => false,
                }
            }
            "exists" => {
                budget.dns()?;
                let arg = arg.ok_or(SpfResult::PermError)?;
                let target = expand_macros(arg, ctx, &domain_lc)?.to_ascii_lowercase();
                if !valid_domain(&target) {
                    return Err(SpfResult::PermError);
                }
                match ctx.dns.get(&target) {
                    Some(a) if a.servfail => return Err(SpfResult::TempError),
                    Some(a) if !a.a.is_empty() => true,
                    _ => {
                        budget.void()?;
                        false
                    }
                }
            }
            "ptr" => return Err(SpfResult::PermError),
            _ => return Err(SpfResult::PermError),
        };
        if matched {
            return Ok(qual.result());
        }
    }
    if let Some(target_spec) = redirect {
        budget.dns()?;
        let target = expand_macros(&target_spec, ctx, &domain_lc)?.to_ascii_lowercase();
        return match eval_domain(ctx, budget, visited, &target)? {
            SpfResult::None => Err(SpfResult::PermError),
            r => Ok(r),
        };
    }
    Ok(SpfResult::Neutral)
}

fn split_prefix(arg: &str, max: u8) -> Result<(&str, u8), SpfResult> {
    match arg.split_once('/') {
        Some((addr, p)) => Ok((addr, parse_cidr(p, max)?)),
        None => Ok((arg, max)),
    }
}

fn target_domain(arg: Option<&str>, ctx: &Ctx, domain: &str) -> Result<String, SpfResult> {
    match arg {
        None => Ok(domain.to_string()),
        Some(a) => {
            // Strip optional /cidr suffixes before macro expansion.
            let spec = a.split('/').next().unwrap_or(a);
            if spec.is_empty() {
                return Ok(domain.to_string());
            }
            let expanded = expand_macros(spec, ctx, domain)?.to_ascii_lowercase();
            if !valid_domain(&expanded) {
                return Err(SpfResult::PermError);
            }
            Ok(expanded)
        }
    }
}

fn addr_match(
    ctx: &Ctx,
    budget: &mut Budget,
    target: &str,
    arg: Option<&str>,
) -> Result<bool, SpfResult> {
    // Optional dual CIDR: a:domain/24//64
    let (p4, p6) = match arg {
        Some(a) => {
            let mut parts = a.split('/');
            let _spec = parts.next();
            let p4 = match parts.next() {
                Some("") | None => 32,
                Some(p) => parse_cidr(p, 32)?,
            };
            let p6 = match parts.next() {
                Some("") | None => 128,
                Some(p) => parse_cidr(p, 128)?,
            };
            if parts.next().is_some() {
                return Err(SpfResult::PermError);
            }
            (p4, p6)
        }
        None => (32, 128),
    };
    match ctx.dns.get(target) {
        Some(a) if a.servfail => Err(SpfResult::TempError),
        Some(a) => {
            let m = match ctx.ip {
                IpAddr::V4(v4) => a.a.iter().any(|n| ip4_match(v4, *n, p4)),
                IpAddr::V6(v6) => a.aaaa.iter().any(|n| ip6_match(v6, *n, p6)),
            };
            if a.a.is_empty() && a.aaaa.is_empty() {
                budget.void()?;
            }
            Ok(m)
        }
        None => {
            budget.void()?;
            Ok(false)
        }
    }
}

fn validate_term(term: &str, redirect: &mut Option<String>) -> Result<(), SpfResult> {
    if term.is_empty() || term.len() > 512 {
        return Err(SpfResult::PermError);
    }
    if let Some((name, value)) = term.split_once('=') {
        if !term.contains(':') {
            match name.to_ascii_lowercase().as_str() {
                "redirect" => {
                    if redirect.is_some() || value.is_empty() {
                        return Err(SpfResult::PermError);
                    }
                    *redirect = Some(value.to_string());
                    return Ok(());
                }
                "exp" => return Ok(()),
                _ => return Ok(()), // unknown modifiers are ignored per RFC
            }
        }
    }
    let body = term
        .strip_prefix(['+', '-', '~', '?'])
        .unwrap_or(term);
    let mech = body.split([':', '/']).next().unwrap_or("");
    match mech.to_ascii_lowercase().as_str() {
        "all" | "ip4" | "ip6" | "a" | "mx" | "include" | "exists" | "ptr" => Ok(()),
        _ => Err(SpfResult::PermError),
    }
}
