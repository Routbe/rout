//! DNS observation over DNS-over-HTTPS JSON (RFC 8484 is wire-format;
//! the JSON API is the de-facto resolver interface Cloudflare and
//! Google both serve). Trust note, stated in every report detail:
//! the AD bit is the *resolver's* DNSSEC validation result, not our
//! own chain validation. DS/DNSKEY presence is checked separately so
//! a resolver claiming AD for an unsigned zone still shows up.

use crate::net::Transport;

#[derive(Debug, Clone)]
pub struct DohAnswer {
    pub status: u64, // DNS RCODE: 0 NOERROR, 3 NXDOMAIN
    pub ad: bool,    // resolver validated DNSSEC
    pub records: Vec<String>,
}

pub fn doh_query(
    transport: &Transport,
    doh_host: &str,
    name: &str,
    record_type: &str,
) -> Result<DohAnswer, String> {
    // Names/types come from our own constants and validated host
    // arguments; still, refuse anything that could break out of the
    // query string.
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
        || !record_type.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(format!(
            "refusing suspicious DNS query {name} {record_type}"
        ));
    }
    let path = format!("/dns-query?name={name}&type={record_type}");
    let response = transport.get(doh_host, &path, None, "application/dns-json")?;
    if response.status != 200 {
        return Err(format!("DoH {doh_host} answered HTTP {}", response.status));
    }
    parse_doh_json(&response.body)
}

/// Pure parser for the DoH JSON shape, fixture-tested.
pub fn parse_doh_json(body: &[u8]) -> Result<DohAnswer, String> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("DoH JSON: {e}"))?;
    let status = value
        .get("Status")
        .and_then(|s| s.as_u64())
        .ok_or("DoH JSON missing Status")?;
    let ad = value.get("AD").and_then(|a| a.as_bool()).unwrap_or(false);
    let records = value
        .get("Answer")
        .and_then(|a| a.as_array())
        .map(|answers| {
            answers
                .iter()
                .filter_map(|a| a.get("data").and_then(|d| d.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(DohAnswer {
        status,
        ad,
        records,
    })
}

/// One parsed TLSA record: usage, selector, matching type, hex data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    pub data_hex: String,
}

pub fn parse_tlsa(record: &str) -> Result<Tlsa, String> {
    let mut parts = record.split_whitespace();
    let usage: u8 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or("bad TLSA usage")?;
    let selector: u8 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or("bad TLSA selector")?;
    let matching_type: u8 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or("bad TLSA matching type")?;
    let data_hex: String = parts.collect::<Vec<_>>().join("").to_ascii_lowercase();
    if data_hex.is_empty() || crate::hex_decode(&data_hex).is_err() {
        return Err("bad TLSA certificate data".to_string());
    }
    Ok(Tlsa {
        usage,
        selector,
        matching_type,
        data_hex,
    })
}

/// Parsed CAA record fields we judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caa {
    pub tag: String,
    pub value: String,
}

pub fn parse_caa(record: &str) -> Result<Caa, String> {
    // `0 issue "letsencrypt.org; accounturi=...; validationmethods=dns-01"`
    let mut parts = record.splitn(3, ' ');
    let _flags: u8 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or("bad CAA flags")?;
    let tag = parts.next().ok_or("missing CAA tag")?.to_string();
    let value = parts
        .next()
        .ok_or("missing CAA value")?
        .trim()
        .trim_matches('"')
        .to_string();
    Ok(Caa { tag, value })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_fixture() {
        let body = br#"{"Status":0,"AD":true,"Answer":[{"name":"rout.be","type":257,"TTL":3600,"data":"0 issue \"letsencrypt.org\""}]}"#;
        let answer = parse_doh_json(body).unwrap();
        assert_eq!(answer.status, 0);
        assert!(answer.ad);
        assert_eq!(answer.records.len(), 1);
        let caa = parse_caa(&answer.records[0]).unwrap();
        assert_eq!(caa.tag, "issue");
        assert_eq!(caa.value, "letsencrypt.org");
    }

    #[test]
    fn tlsa_parse_and_reject() {
        let tlsa = parse_tlsa(&format!("3 1 1 {}", "ab".repeat(32))).unwrap();
        assert_eq!((tlsa.usage, tlsa.selector, tlsa.matching_type), (3, 1, 1));
        assert!(parse_tlsa("3 1 1 nothex").is_err());
        assert!(parse_tlsa("3 1").is_err());
    }
}
