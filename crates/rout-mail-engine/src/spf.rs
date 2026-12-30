//! RFC 7208 SPF evaluation, Sans-IO (ROUT / Delplanche).
//!
//! The caller owns DNS: it supplies a [`DnsResolver`] and this
//! module owns the fail-closed decision. Hard limits from RFC 7208
//! §4.6.4 are enforced as `PermError`, never as silent truncation:
//! at most 10 DNS-querying mechanisms/modifiers per evaluation
//! (include/redirect/a/mx/ptr/exists), at most 2 void lookups, at
//! most 10 MX records / 10 PTR names examined, macro expansion
//! capped, and include/redirect loops detected with a visited set
//! (a domain may not be re-entered while it is on the stack, and
//! the total number of distinct SPF records evaluated is capped).
//!
//! `ptr` is evaluated (some senders still publish it) but a match
//! through `ptr` alone is reported in the trace so policy can
//! distrust it, per RFC 7208 §5.5 ("SHOULD NOT be used").

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_DNS_MECHANISMS: usize = 10;
pub const MAX_VOID_LOOKUPS: usize = 2;
pub const MAX_MX_HOSTS: usize = 10;
pub const MAX_PTR_NAMES: usize = 10;
pub const MAX_RECORDS_EVALUATED: usize = 11;
pub const MAX_MACRO_EXPANSION: usize = 255;
pub const MAX_TERMS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfResult {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    TempError,
    PermError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    /// NXDOMAIN / no data: a void lookup.
    Void,
    /// SERVFAIL / timeout: TempError.
    Temporary,
}

/// Sans-IO DNS. Implementations must not follow CNAMEs silently
/// beyond what their resolver already does; returned names are
/// compared case-insensitively with any trailing dot stripped.
pub trait DnsResolver {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError>;
    fn a(&self, name: &str) -> Result<Vec<Ipv4Addr>, DnsError>;
    fn aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, DnsError>;
    /// MX exchange hostnames (preference order irrelevant here).
    fn mx(&self, name: &str) -> Result<Vec<String>, DnsError>;
    fn ptr(&self, ip: IpAddr) -> Result<Vec<String>, DnsError>;
    fn exists(&self, name: &str) -> Result<bool, DnsError>;
}

#[derive(Debug, Clone)]
pub struct SpfQuery<'a> {
    pub ip: IpAddr,
    /// MAIL FROM domain, or HELO domain when MAIL FROM is empty.
    pub domain: &'a str,
    /// Full MAIL FROM address (macro %{s}); for HELO use
    /// `postmaster@<helo>` per RFC 7208 §4.3.
    pub sender: &'a str,
    pub helo: &'a str,
    /// Receiving hostname (macro %{r}); caller-supplied.
    pub receiver: &'a str,
    pub now_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfOutcome {
    pub result: SpfResult,
    /// Domain whose record produced the result (include/redirect
    /// target when the decision came from there).
    pub evaluated_domain: String,
    pub dns_mechanisms: usize,
    pub void_lookups: usize,
    pub matched_via_ptr: bool,
    pub explanation: Option<String>,
}

struct State<'r, R: DnsResolver> {
    resolver: &'r R,
    dns_mechanisms: usize,
    void_lookups: usize,
    records_evaluated: usize,
    matched_via_ptr: bool,
    stack: Vec<String>,
}

fn norm_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn valid_spf_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.is_ascii()
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
}

/// Select the single SPF record from TXT strings. Multiple
/// `v=spf1` records are a PermError (RFC 7208 §4.5); records are
/// matched case-insensitively and must be followed by space/EOL.
pub fn select_spf_record(txts: &[String]) -> Result<Option<String>, SpfResult> {
    let mut found: Option<String> = None;
    for t in txts {
        let lower = t.to_ascii_lowercase();
        if lower == "v=spf1" || lower.starts_with("v=spf1 ") || lower.starts_with("v=spf1\t") {
            if found.is_some() {
                return Err(SpfResult::PermError);
            }
            found = Some(t.clone());
        }
    }
    Ok(found)
}

impl<R: DnsResolver> State<'_, R> {
    fn count_dns(&mut self) -> Result<(), SpfResult> {
        self.dns_mechanisms += 1;
        if self.dns_mechanisms > MAX_DNS_MECHANISMS {
            return Err(SpfResult::PermError);
        }
        Ok(())
    }
    fn count_void(&mut self) -> Result<(), SpfResult> {
        self.void_lookups += 1;
        if self.void_lookups > MAX_VOID_LOOKUPS {
            return Err(SpfResult::PermError);
        }
        Ok(())
    }
    fn txt_spf(&mut self, domain: &str) -> Result<Option<String>, SpfResult> {
        match self.resolver.txt(domain) {
            Ok(txts) => {
                let rec = select_spf_record(&txts)?;
                if rec.is_none() {
                    self.count_void()?;
                }
                Ok(rec)
            }
            Err(DnsError::Void) => {
                self.count_void()?;
                Ok(None)
            }
            Err(DnsError::Temporary) => Err(SpfResult::TempError),
        }
    }
}

/// Macro expansion (RFC 7208 §7). Unknown macro letters, bad
/// transformers and expansions over 255 octets are PermError.
/// `%{p}` (validated domain) is approximated by the current domain
/// only when a PTR match was already established by the caller via
/// `validated_domain`; otherwise it expands to "unknown" as the RFC
/// requires when validation fails.
pub fn expand_macros(
    input: &str,
    q: &SpfQuery<'_>,
    current_domain: &str,
    validated_domain: Option<&str>,
) -> Result<String, SpfResult> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i] as char);
            i += 1;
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
                let close = input[i + 2..]
                    .find('}')
                    .map(|p| i + 2 + p)
                    .ok_or(SpfResult::PermError)?;
                let spec = &input[i + 2..close];
                out.push_str(&expand_one(spec, q, current_domain, validated_domain)?);
                i = close + 1;
            }
            _ => return Err(SpfResult::PermError),
        }
        if out.len() > MAX_MACRO_EXPANSION {
            return Err(SpfResult::PermError);
        }
    }
    if out.len() > MAX_MACRO_EXPANSION {
        return Err(SpfResult::PermError);
    }
    Ok(out)
}

fn expand_one(
    spec: &str,
    q: &SpfQuery<'_>,
    current_domain: &str,
    validated_domain: Option<&str>,
) -> Result<String, SpfResult> {
    let mut chars = spec.chars();
    let letter = chars.next().ok_or(SpfResult::PermError)?;
    let upper = letter.is_ascii_uppercase();
    let rest: String = chars.collect();
    // Transformer: optional digits, optional 'r', optional delimiters.
    let mut idx = 0;
    let rb = rest.as_bytes();
    while idx < rb.len() && rb[idx].is_ascii_digit() {
        idx += 1;
    }
    let digits: Option<usize> = if idx > 0 {
        Some(rest[..idx].parse().map_err(|_| SpfResult::PermError)?)
    } else {
        None
    };
    if digits == Some(0) {
        return Err(SpfResult::PermError);
    }
    let mut reverse = false;
    if idx < rb.len() && rb[idx] == b'r' {
        reverse = true;
        idx += 1;
    }
    let delims = &rest[idx..];
    if !delims
        .bytes()
        .all(|c| matches!(c, b'.' | b'-' | b'+' | b',' | b'/' | b'_' | b'='))
    {
        return Err(SpfResult::PermError);
    }
    let (local, sender_domain) = match q.sender.rsplit_once('@') {
        Some((l, d)) => (l, d),
        None => ("", q.sender),
    };
    let value: String = match letter.to_ascii_lowercase() {
        's' => q.sender.to_string(),
        'l' => local.to_string(),
        'o' => norm_domain(sender_domain),
        'd' => norm_domain(current_domain),
        'i' => match q.ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                // RFC 7208 §7.3: IPv6 as dot-separated nibbles.
                v6.octets()
                    .iter()
                    .flat_map(|b| [format!("{:x}", b >> 4), format!("{:x}", b & 0xf)])
                    .collect::<Vec<_>>()
                    .join(".")
            }
        },
        'p' => validated_domain.map_or_else(|| "unknown".to_string(), norm_domain),
        'v' => {
            if q.ip.is_ipv4() {
                "in-addr".into()
            } else {
                "ip6".into()
            }
        }
        'h' => norm_domain(q.helo),
        'c' => q.ip.to_string(),
        'r' => norm_domain(q.receiver),
        't' => q.now_unix.to_string(),
        _ => return Err(SpfResult::PermError),
    };
    // Split on delimiters (default '.'), reverse, take rightmost N.
    let delim_set: Vec<char> = if delims.is_empty() {
        vec!['.']
    } else {
        delims.chars().collect()
    };
    let mut parts: Vec<&str> = value.split(|c| delim_set.contains(&c)).collect();
    if reverse {
        parts.reverse();
    }
    if let Some(n) = digits {
        if n < parts.len() {
            parts = parts[parts.len() - n..].to_vec();
        }
    }
    let joined = parts.join(".");
    Ok(if upper { url_escape(&joined) } else { joined })
}

fn url_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Qualifier {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

impl Qualifier {
    fn result(self) -> SpfResult {
        match self {
            Qualifier::Pass => SpfResult::Pass,
            Qualifier::Fail => SpfResult::Fail,
            Qualifier::SoftFail => SpfResult::SoftFail,
            Qualifier::Neutral => SpfResult::Neutral,
        }
    }
}

fn parse_cidr(s: &str, max: u8) -> Result<u8, SpfResult> {
    let n: u8 = s.parse().map_err(|_| SpfResult::PermError)?;
    if n > max {
        return Err(SpfResult::PermError);
    }
    Ok(n)
}

fn ip4_match(ip: Ipv4Addr, net: Ipv4Addr, cidr: u8) -> bool {
    if cidr == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - u32::from(cidr));
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ip6_match(ip: Ipv6Addr, net: Ipv6Addr, cidr: u8) -> bool {
    if cidr == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - u32::from(cidr));
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

/// Evaluate SPF for `q`. Never panics on hostile records; every
/// malformed shape is PermError, every resolver failure is
/// TempError or a counted void lookup.
pub fn evaluate<R: DnsResolver>(resolver: &R, q: &SpfQuery<'_>) -> SpfOutcome {
    let mut state = State {
        resolver,
        dns_mechanisms: 0,
        void_lookups: 0,
        records_evaluated: 0,
        matched_via_ptr: false,
        stack: Vec::new(),
    };
    let domain = norm_domain(q.domain);
    let (result, evaluated, explanation) = match eval_domain(&mut state, q, &domain, true) {
        Ok(v) => v,
        Err(e) => (e, domain.clone(), None),
    };
    SpfOutcome {
        result,
        evaluated_domain: evaluated,
        dns_mechanisms: state.dns_mechanisms,
        void_lookups: state.void_lookups,
        matched_via_ptr: state.matched_via_ptr,
        explanation,
    }
}

/// Returns (result, evaluated_domain, exp). `top` distinguishes the
/// initial record (None when absent) from include targets (absent
/// record inside include is PermError, RFC 7208 §5.2).
fn eval_domain<R: DnsResolver>(
    state: &mut State<'_, R>,
    q: &SpfQuery<'_>,
    domain: &str,
    top: bool,
) -> Result<(SpfResult, String, Option<String>), SpfResult> {
    if !valid_spf_domain(domain) {
        return Err(SpfResult::PermError);
    }
    if state.stack.iter().any(|d| d == domain) {
        // include/redirect loop: anti-macro-loop guard.
        return Err(SpfResult::PermError);
    }
    state.records_evaluated += 1;
    if state.records_evaluated > MAX_RECORDS_EVALUATED {
        return Err(SpfResult::PermError);
    }
    let record = match state.txt_spf(domain)? {
        Some(r) => r,
        None => {
            if top {
                return Ok((SpfResult::None, domain.to_string(), None));
            }
            return Err(SpfResult::PermError);
        }
    };
    state.stack.push(domain.to_string());
    let out = eval_record(state, q, domain, &record);
    state.stack.pop();
    out
}

fn eval_record<R: DnsResolver>(
    state: &mut State<'_, R>,
    q: &SpfQuery<'_>,
    domain: &str,
    record: &str,
) -> Result<(SpfResult, String, Option<String>), SpfResult> {
    let terms: Vec<&str> = record.split_ascii_whitespace().collect();
    if terms.len() > MAX_TERMS || terms.is_empty() || !terms[0].eq_ignore_ascii_case("v=spf1") {
        return Err(SpfResult::PermError);
    }
    let mut redirect: Option<String> = None;
    let mut exp_domain: Option<String> = None;
    let mut seen_modifiers: HashSet<String> = HashSet::new();
    for term in &terms[1..] {
        // Modifier: name=value where name is not a mechanism.
        if let Some(eq) = term.find('=') {
            let name = term[..eq].to_ascii_lowercase();
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                && !matches!(
                    name.as_str(),
                    "all" | "ip4" | "ip6" | "a" | "mx" | "ptr" | "exists" | "include"
                )
            {
                if !seen_modifiers.insert(name.clone()) {
                    return Err(SpfResult::PermError);
                }
                let value = expand_macros(&term[eq + 1..], q, domain, None)?;
                match name.as_str() {
                    "redirect" => redirect = Some(norm_domain(&value)),
                    "exp" => exp_domain = Some(norm_domain(&value)),
                    _ => {} // unknown modifiers ignored (RFC 7208 §6)
                }
                continue;
            }
        }
        let (qual, mech) = match term.as_bytes()[0] {
            b'+' => (Qualifier::Pass, &term[1..]),
            b'-' => (Qualifier::Fail, &term[1..]),
            b'~' => (Qualifier::SoftFail, &term[1..]),
            b'?' => (Qualifier::Neutral, &term[1..]),
            _ => (Qualifier::Pass, *term),
        };
        if mech.is_empty() {
            return Err(SpfResult::PermError);
        }
        if let Some(matched) = eval_mechanism(state, q, domain, mech)? {
            if matched {
                let explanation = if qual == Qualifier::Fail {
                    fetch_exp(state, q, domain, exp_domain.as_deref())
                } else {
                    None
                };
                return Ok((qual.result(), domain.to_string(), explanation));
            }
        }
    }
    if let Some(target) = redirect {
        state.count_dns()?;
        if !valid_spf_domain(&target) {
            return Err(SpfResult::PermError);
        }
        // Redirect result replaces ours entirely; a missing record
        // at the target is PermError (not None).
        let (result, evaluated, _) = eval_domain(state, q, &target, false)?;
        if result == SpfResult::None {
            return Err(SpfResult::PermError);
        }
        return Ok((result, evaluated, None));
    }
    Ok((SpfResult::Neutral, domain.to_string(), None))
}

fn fetch_exp<R: DnsResolver>(
    state: &mut State<'_, R>,
    q: &SpfQuery<'_>,
    domain: &str,
    exp_domain: Option<&str>,
) -> Option<String> {
    // exp= is fetched only on Fail and its own lookup does not
    // count against the mechanism limit, but a failure to fetch
    // must never change the result.
    let name = exp_domain?;
    let txts = state.resolver.txt(name).ok()?;
    let first = txts.first()?;
    expand_macros(first, q, domain, None).ok()
}

/// Ok(Some(true/false)) = mechanism matched/did not match.
/// Errors are TempError/PermError and abort evaluation.
fn eval_mechanism<R: DnsResolver>(
    state: &mut State<'_, R>,
    q: &SpfQuery<'_>,
    domain: &str,
    mech: &str,
) -> Result<Option<bool>, SpfResult> {
    let (name, arg) = split_mechanism(mech);
    match name.as_str() {
        "all" => {
            if arg.is_some() {
                return Err(SpfResult::PermError);
            }
            Ok(Some(true))
        }
        "ip4" => {
            let arg = arg.ok_or(SpfResult::PermError)?;
            let (addr, cidr) = split_cidr(arg, 32)?;
            let net: Ipv4Addr = addr.parse().map_err(|_| SpfResult::PermError)?;
            Ok(Some(match q.ip {
                IpAddr::V4(ip) => ip4_match(ip, net, cidr),
                IpAddr::V6(_) => false,
            }))
        }
        "ip6" => {
            let arg = arg.ok_or(SpfResult::PermError)?;
            let (addr, cidr) = split_cidr(arg, 128)?;
            let net: Ipv6Addr = addr.parse().map_err(|_| SpfResult::PermError)?;
            Ok(Some(match q.ip {
                IpAddr::V6(ip) => ip6_match(ip, net, cidr),
                IpAddr::V4(_) => false,
            }))
        }
        "a" => {
            state.count_dns()?;
            let (target, cidr4, cidr6) = dual_cidr_arg(arg, domain, q)?;
            Ok(Some(match q.ip {
                IpAddr::V4(ip) => match state.resolver.a(&target) {
                    Ok(addrs) => {
                        if addrs.is_empty() {
                            state.count_void()?;
                        }
                        addrs.iter().any(|a| ip4_match(ip, *a, cidr4))
                    }
                    Err(DnsError::Void) => {
                        state.count_void()?;
                        false
                    }
                    Err(DnsError::Temporary) => return Err(SpfResult::TempError),
                },
                IpAddr::V6(ip) => match state.resolver.aaaa(&target) {
                    Ok(addrs) => {
                        if addrs.is_empty() {
                            state.count_void()?;
                        }
                        addrs.iter().any(|a| ip6_match(ip, *a, cidr6))
                    }
                    Err(DnsError::Void) => {
                        state.count_void()?;
                        false
                    }
                    Err(DnsError::Temporary) => return Err(SpfResult::TempError),
                },
            }))
        }
        "mx" => {
            state.count_dns()?;
            let (target, cidr4, cidr6) = dual_cidr_arg(arg, domain, q)?;
            let hosts = match state.resolver.mx(&target) {
                Ok(h) => h,
                Err(DnsError::Void) => {
                    state.count_void()?;
                    return Ok(Some(false));
                }
                Err(DnsError::Temporary) => return Err(SpfResult::TempError),
            };
            if hosts.is_empty() {
                state.count_void()?;
                return Ok(Some(false));
            }
            if hosts.len() > MAX_MX_HOSTS {
                // RFC 7208 §4.6.4: more than 10 MX => PermError
                // rather than silently checking a subset.
                return Err(SpfResult::PermError);
            }
            for host in &hosts {
                let host = norm_domain(host);
                let matched = match q.ip {
                    IpAddr::V4(ip) => match state.resolver.a(&host) {
                        Ok(addrs) => addrs.iter().any(|a| ip4_match(ip, *a, cidr4)),
                        Err(DnsError::Void) => false,
                        Err(DnsError::Temporary) => return Err(SpfResult::TempError),
                    },
                    IpAddr::V6(ip) => match state.resolver.aaaa(&host) {
                        Ok(addrs) => addrs.iter().any(|a| ip6_match(ip, *a, cidr6)),
                        Err(DnsError::Void) => false,
                        Err(DnsError::Temporary) => return Err(SpfResult::TempError),
                    },
                };
                if matched {
                    return Ok(Some(true));
                }
            }
            Ok(Some(false))
        }
        "ptr" => {
            state.count_dns()?;
            let target = match arg {
                Some(a) => {
                    let a = a.strip_prefix(':').ok_or(SpfResult::PermError)?;
                    norm_domain(&expand_macros(a, q, domain, None)?)
                }
                None => domain.to_string(),
            };
            if !valid_spf_domain(&target) {
                return Err(SpfResult::PermError);
            }
            let names = match state.resolver.ptr(q.ip) {
                Ok(n) => n,
                Err(DnsError::Void) => {
                    state.count_void()?;
                    return Ok(Some(false));
                }
                Err(DnsError::Temporary) => return Err(SpfResult::TempError),
            };
            if names.len() > MAX_PTR_NAMES {
                return Err(SpfResult::PermError);
            }
            for name in &names {
                let name = norm_domain(name);
                if name != target && !name.ends_with(&format!(".{target}")) {
                    continue;
                }
                // Forward-confirm (RFC 7208 §5.5).
                let confirmed = match q.ip {
                    IpAddr::V4(ip) => state
                        .resolver
                        .a(&name)
                        .map(|v| v.contains(&ip))
                        .unwrap_or(false),
                    IpAddr::V6(ip) => state
                        .resolver
                        .aaaa(&name)
                        .map(|v| v.contains(&ip))
                        .unwrap_or(false),
                };
                if confirmed {
                    state.matched_via_ptr = true;
                    return Ok(Some(true));
                }
            }
            Ok(Some(false))
        }
        "exists" => {
            state.count_dns()?;
            let arg = arg.ok_or(SpfResult::PermError)?;
            let a = arg.strip_prefix(':').ok_or(SpfResult::PermError)?;
            let target = norm_domain(&expand_macros(a, q, domain, None)?);
            if !valid_spf_domain(&target) {
                return Err(SpfResult::PermError);
            }
            match state.resolver.exists(&target) {
                Ok(true) => Ok(Some(true)),
                Ok(false) => {
                    state.count_void()?;
                    Ok(Some(false))
                }
                Err(DnsError::Void) => {
                    state.count_void()?;
                    Ok(Some(false))
                }
                Err(DnsError::Temporary) => Err(SpfResult::TempError),
            }
        }
        "include" => {
            state.count_dns()?;
            let arg = arg.ok_or(SpfResult::PermError)?;
            let a = arg.strip_prefix(':').ok_or(SpfResult::PermError)?;
            let target = norm_domain(&expand_macros(a, q, domain, None)?);
            if !valid_spf_domain(&target) {
                return Err(SpfResult::PermError);
            }
            let (result, _, _) = eval_domain(state, q, &target, false)?;
            match result {
                SpfResult::Pass => Ok(Some(true)),
                SpfResult::Fail | SpfResult::SoftFail | SpfResult::Neutral => Ok(Some(false)),
                SpfResult::None => Err(SpfResult::PermError),
                SpfResult::TempError => Err(SpfResult::TempError),
                SpfResult::PermError => Err(SpfResult::PermError),
            }
        }
        _ => Err(SpfResult::PermError),
    }
}

fn split_mechanism(mech: &str) -> (String, Option<&str>) {
    // Mechanism name ends at ':', '/' or end.
    let end = mech.find([':', '/']).unwrap_or(mech.len());
    let (name, rest) = mech.split_at(end);
    (
        name.to_ascii_lowercase(),
        if rest.is_empty() { None } else { Some(rest) },
    )
}

fn split_cidr(arg: &str, max: u8) -> Result<(&str, u8), SpfResult> {
    // arg includes the leading ':' from split_mechanism.
    let arg = arg.strip_prefix(':').ok_or(SpfResult::PermError)?;
    match arg.split_once('/') {
        Some((addr, cidr)) => Ok((addr, parse_cidr(cidr, max)?)),
        None => Ok((arg, max)),
    }
}

/// `a`/`mx` argument: optional `:domain`, optional `/cidr4`,
/// optional `//cidr6` (RFC 7208 §5.3/§5.4 dual-cidr-length).
fn dual_cidr_arg(
    arg: Option<&str>,
    domain: &str,
    q: &SpfQuery<'_>,
) -> Result<(String, u8, u8), SpfResult> {
    let mut target = domain.to_string();
    let mut cidr4 = 32u8;
    let mut cidr6 = 128u8;
    if let Some(arg) = arg {
        let mut rest = arg;
        if let Some(stripped) = rest.strip_prefix(':') {
            let (dom, tail) = match stripped.find('/') {
                Some(p) => (&stripped[..p], &stripped[p..]),
                None => (stripped, ""),
            };
            target = norm_domain(&expand_macros(dom, q, domain, None)?);
            rest = tail;
        }
        if !rest.is_empty() {
            if let Some(v6) = rest.strip_prefix("//") {
                cidr6 = parse_cidr(v6, 128)?;
            } else if let Some(v4) = rest.strip_prefix('/') {
                match v4.split_once("//") {
                    Some((a, b)) => {
                        cidr4 = parse_cidr(a, 32)?;
                        cidr6 = parse_cidr(b, 128)?;
                    }
                    None => cidr4 = parse_cidr(v4, 32)?,
                }
            } else {
                return Err(SpfResult::PermError);
            }
        }
    }
    if !valid_spf_domain(&target) {
        return Err(SpfResult::PermError);
    }
    Ok((target, cidr4, cidr6))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeDns {
        txt: HashMap<String, Vec<String>>,
        a: HashMap<String, Vec<Ipv4Addr>>,
        aaaa: HashMap<String, Vec<Ipv6Addr>>,
        mx: HashMap<String, Vec<String>>,
        ptr: HashMap<String, Vec<String>>,
        exists: HashMap<String, bool>,
        temp_fail: bool,
    }
    impl DnsResolver for FakeDns {
        fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
            if self.temp_fail {
                return Err(DnsError::Temporary);
            }
            self.txt.get(name).cloned().ok_or(DnsError::Void)
        }
        fn a(&self, name: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
            self.a.get(name).cloned().ok_or(DnsError::Void)
        }
        fn aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
            self.aaaa.get(name).cloned().ok_or(DnsError::Void)
        }
        fn mx(&self, name: &str) -> Result<Vec<String>, DnsError> {
            self.mx.get(name).cloned().ok_or(DnsError::Void)
        }
        fn ptr(&self, ip: IpAddr) -> Result<Vec<String>, DnsError> {
            self.ptr.get(&ip.to_string()).cloned().ok_or(DnsError::Void)
        }
        fn exists(&self, name: &str) -> Result<bool, DnsError> {
            Ok(self.exists.get(name).copied().unwrap_or(false))
        }
    }

    fn query<'a>(ip: &str, domain: &'a str) -> SpfQuery<'a> {
        SpfQuery {
            ip: ip.parse().unwrap(),
            domain,
            sender: "alice@sender.example",
            helo: "mail.sender.example",
            receiver: "mx.routmail.eu",
            now_unix: 1_800_000_000,
        }
    }

    fn dns_with(record: &str) -> FakeDns {
        let mut d = FakeDns::default();
        d.txt.insert("sender.example".into(), vec![record.into()]);
        d
    }

    #[test]
    fn basic_qualifiers_and_cidr() {
        let d = dns_with("v=spf1 ip4:192.0.2.0/24 -all");
        assert_eq!(
            evaluate(&d, &query("192.0.2.9", "sender.example")).result,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate(&d, &query("198.51.100.9", "sender.example")).result,
            SpfResult::Fail
        );
        let d = dns_with("v=spf1 ip6:2001:db8::/32 ~all");
        assert_eq!(
            evaluate(&d, &query("2001:db8::1", "sender.example")).result,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate(&d, &query("2001:db9::1", "sender.example")).result,
            SpfResult::SoftFail
        );
        let d = dns_with("v=spf1 ?all");
        assert_eq!(
            evaluate(&d, &query("192.0.2.1", "sender.example")).result,
            SpfResult::Neutral
        );
        // No record -> None; two records -> PermError.
        let d = FakeDns::default();
        assert_eq!(
            evaluate(&d, &query("192.0.2.1", "sender.example")).result,
            SpfResult::None
        );
        let mut d = dns_with("v=spf1 -all");
        d.txt
            .get_mut("sender.example")
            .unwrap()
            .push("v=spf1 ~all".into());
        assert_eq!(
            evaluate(&d, &query("192.0.2.1", "sender.example")).result,
            SpfResult::PermError
        );
        // Unknown mechanism / bad cidr -> PermError, never Pass.
        let d = dns_with("v=spf1 bogus -all");
        assert_eq!(
            evaluate(&d, &query("192.0.2.1", "sender.example")).result,
            SpfResult::PermError
        );
        let d = dns_with("v=spf1 ip4:192.0.2.0/33 -all");
        assert_eq!(
            evaluate(&d, &query("192.0.2.1", "sender.example")).result,
            SpfResult::PermError
        );
    }

    #[test]
    fn include_redirect_and_loops() {
        let mut d = dns_with("v=spf1 include:_spf.example -all");
        d.txt.insert(
            "_spf.example".into(),
            vec!["v=spf1 ip4:192.0.2.0/24 -all".into()],
        );
        assert_eq!(
            evaluate(&d, &query("192.0.2.5", "sender.example")).result,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate(&d, &query("198.51.100.5", "sender.example")).result,
            SpfResult::Fail
        );
        // Self-include loop and mutual loop are PermError.
        let d = dns_with("v=spf1 include:sender.example -all");
        assert_eq!(
            evaluate(&d, &query("192.0.2.5", "sender.example")).result,
            SpfResult::PermError
        );
        let mut d = dns_with("v=spf1 include:b.example -all");
        d.txt.insert(
            "b.example".into(),
            vec!["v=spf1 include:sender.example -all".into()],
        );
        assert_eq!(
            evaluate(&d, &query("192.0.2.5", "sender.example")).result,
            SpfResult::PermError
        );
        // Redirect loop.
        let d = dns_with("v=spf1 redirect=sender.example");
        assert_eq!(
            evaluate(&d, &query("192.0.2.5", "sender.example")).result,
            SpfResult::PermError
        );
        // Include of missing record is PermError, not None.
        let d = dns_with("v=spf1 include:missing.example -all");
        assert_eq!(
            evaluate(&d, &query("192.0.2.5", "sender.example")).result,
            SpfResult::PermError
        );
    }

    #[test]
    fn dns_mechanism_and_void_limits() {
        // 11 includes in a chain exceed the 10-mechanism limit.
        let mut d = FakeDns::default();
        d.txt.insert(
            "sender.example".into(),
            vec!["v=spf1 include:d1.example -all".into()],
        );
        for i in 1..=11 {
            d.txt.insert(
                format!("d{i}.example"),
                vec![format!("v=spf1 include:d{}.example -all", i + 1)],
            );
        }
        d.txt.insert(
            "d12.example".into(),
            vec!["v=spf1 ip4:192.0.2.0/24 -all".into()],
        );
        let out = evaluate(&d, &query("192.0.2.5", "sender.example"));
        assert_eq!(out.result, SpfResult::PermError);
        assert!(out.dns_mechanisms > MAX_DNS_MECHANISMS);
        // Three void exists lookups exceed the void limit.
        let d = dns_with("v=spf1 exists:a.example exists:b.example exists:c.example -all");
        let out = evaluate(&d, &query("192.0.2.5", "sender.example"));
        assert_eq!(out.result, SpfResult::PermError);
        assert!(out.void_lookups > MAX_VOID_LOOKUPS);
        // TempError propagates.
        let mut d = dns_with("v=spf1 -all");
        d.temp_fail = true;
        assert_eq!(
            evaluate(&d, &query("192.0.2.5", "sender.example")).result,
            SpfResult::TempError
        );
    }

    #[test]
    fn a_mx_ptr_exists_and_macros() {
        let mut d = dns_with("v=spf1 a mx -all");
        d.a.insert("sender.example".into(), vec!["192.0.2.10".parse().unwrap()]);
        d.mx.insert("sender.example".into(), vec!["mail.sender.example".into()]);
        d.a.insert(
            "mail.sender.example".into(),
            vec!["192.0.2.11".parse().unwrap()],
        );
        assert_eq!(
            evaluate(&d, &query("192.0.2.10", "sender.example")).result,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate(&d, &query("192.0.2.11", "sender.example")).result,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate(&d, &query("192.0.2.12", "sender.example")).result,
            SpfResult::Fail
        );
        // Macro exists: %{i} and %{d} expansion, unknown macro PermError.
        let mut d = dns_with("v=spf1 exists:%{i}.%{d} -all");
        d.exists.insert("192.0.2.7.sender.example".into(), true);
        assert_eq!(
            evaluate(&d, &query("192.0.2.7", "sender.example")).result,
            SpfResult::Pass
        );
        let d = dns_with("v=spf1 exists:%{z}.example -all");
        assert_eq!(
            evaluate(&d, &query("192.0.2.7", "sender.example")).result,
            SpfResult::PermError
        );
        // Macro transformer: %{d2} rightmost two labels, reversed.
        let q = query("192.0.2.7", "mail.sender.example");
        assert_eq!(
            expand_macros("%{d2}", &q, "mail.sender.example", None).unwrap(),
            "sender.example"
        );
        assert_eq!(
            expand_macros("%{dr}", &q, "mail.sender.example", None).unwrap(),
            "example.sender.mail"
        );
        assert_eq!(
            expand_macros("%{l}-%{o}", &q, "x.example", None).unwrap(),
            "alice-sender.example"
        );
        // ptr forward-confirmed only.
        let mut d = dns_with("v=spf1 ptr -all");
        d.ptr
            .insert("192.0.2.20".into(), vec!["mail.sender.example".into()]);
        d.a.insert(
            "mail.sender.example".into(),
            vec!["192.0.2.20".parse().unwrap()],
        );
        let out = evaluate(&d, &query("192.0.2.20", "sender.example"));
        assert_eq!(out.result, SpfResult::Pass);
        assert!(out.matched_via_ptr);
        d.a.insert(
            "mail.sender.example".into(),
            vec!["192.0.2.99".parse().unwrap()],
        );
        assert_eq!(
            evaluate(&d, &query("192.0.2.20", "sender.example")).result,
            SpfResult::Fail
        );
    }
}
