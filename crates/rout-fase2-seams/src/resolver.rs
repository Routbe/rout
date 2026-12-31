//! #367 caller seam: DNS resolver policy (SPF/DKIM/DMARC/TLSA/MTA-STS).
//! Transport is caller IO; policy here is fail-closed: DNSSEC AD required
//! for security records, no stale-if-error, bounded CNAME chain, TC bit
//! forces TCP retry, SERVFAIL/REFUSED never cached, TTL clamped.
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RType {
    Txt,
    Mx,
    A,
    Aaaa,
    Tlsa,
    Cname,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub records: Vec<String>,
    pub ttl: u32,
    pub dnssec_ad: bool,
    pub truncated: bool,
    pub cname: Option<String>,
    pub rcode: u8,
}
impl Answer {
    pub fn ok(records: Vec<String>, ttl: u32) -> Self {
        Self {
            records,
            ttl,
            dnssec_ad: true,
            truncated: false,
            cname: None,
            rcode: 0,
        }
    }
}

pub trait Transport {
    fn query(&mut self, name: &str, rtype: RType, tcp: bool) -> Result<Answer, String>;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    DnssecRequired,
    ServFail,
    Loop,
    TooManyHops,
    Transport(String),
    NxDomain,
}
pub const MAX_CNAME_HOPS: usize = 8;
pub const TTL_MIN: u32 = 30;
pub const TTL_MAX: u32 = 86_400;

struct Cached {
    records: Vec<String>,
    expires: u64,
    negative: bool,
}
pub struct Resolver<T: Transport> {
    pub transport: T,
    cache: HashMap<(String, RType), Cached>,
    pub queries: u64,
    pub cache_hits: u64,
}
impl<T: Transport> Resolver<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            cache: HashMap::new(),
            queries: 0,
            cache_hits: 0,
        }
    }
    /// `now` is caller clock (seconds). Security records require AD bit.
    pub fn resolve(
        &mut self,
        name: &str,
        rtype: RType,
        now: u64,
        require_dnssec: bool,
    ) -> Result<Vec<String>, ResolveError> {
        let mut current = name.trim_end_matches('.').to_ascii_lowercase();
        let mut seen = vec![current.clone()];
        for _hop in 0..=MAX_CNAME_HOPS {
            if let Some(c) = self.cache.get(&(current.clone(), rtype)) {
                if now < c.expires {
                    self.cache_hits += 1;
                    if c.negative {
                        return Err(ResolveError::NxDomain);
                    }
                    return Ok(c.records.clone());
                }
            }
            self.queries += 1;
            let mut ans = self
                .transport
                .query(&current, rtype, false)
                .map_err(ResolveError::Transport)?;
            if ans.truncated {
                self.queries += 1;
                ans = self
                    .transport
                    .query(&current, rtype, true)
                    .map_err(ResolveError::Transport)?;
                if ans.truncated {
                    return Err(ResolveError::ServFail);
                }
            }
            match ans.rcode {
                0 => {}
                3 => {
                    // NXDOMAIN: negative-cache with clamped TTL, only if authenticated when required
                    if require_dnssec && !ans.dnssec_ad {
                        return Err(ResolveError::DnssecRequired);
                    }
                    let ttl = ans.ttl.clamp(TTL_MIN, 3600) as u64;
                    self.cache.insert(
                        (current, rtype),
                        Cached {
                            records: vec![],
                            expires: now + ttl,
                            negative: true,
                        },
                    );
                    return Err(ResolveError::NxDomain);
                }
                _ => return Err(ResolveError::ServFail), // never cached
            }
            if require_dnssec && !ans.dnssec_ad {
                return Err(ResolveError::DnssecRequired);
            }
            if let Some(target) = ans.cname.clone() {
                let t = target.trim_end_matches('.').to_ascii_lowercase();
                if seen.contains(&t) {
                    return Err(ResolveError::Loop);
                }
                seen.push(t.clone());
                current = t;
                continue;
            }
            let ttl = ans.ttl.clamp(TTL_MIN, TTL_MAX) as u64;
            self.cache.insert(
                (current, rtype),
                Cached {
                    records: ans.records.clone(),
                    expires: now + ttl,
                    negative: false,
                },
            );
            return Ok(ans.records);
        }
        Err(ResolveError::TooManyHops)
    }
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }
}
