#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_mail_engine::spf::{
    evaluate, expand_macros, DnsError, DnsResolver, SpfQuery, SpfResult,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

struct FuzzDns(String);
impl DnsResolver for FuzzDns {
    fn txt(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        Ok(vec![self.0.clone()])
    }
    fn a(&self, _name: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        Ok(vec![Ipv4Addr::new(192, 0, 2, 1)])
    }
    fn aaaa(&self, _name: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
        Err(DnsError::Void)
    }
    fn mx(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        Ok(vec!["mail.sender.example".into()])
    }
    fn ptr(&self, _ip: IpAddr) -> Result<Vec<String>, DnsError> {
        Err(DnsError::Void)
    }
    fn exists(&self, _name: &str) -> Result<bool, DnsError> {
        Ok(false)
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = std::str::from_utf8(data) {
        let record = if record.to_ascii_lowercase().starts_with("v=spf1") {
            record.to_string()
        } else {
            format!("v=spf1 {record}")
        };
        let dns = FuzzDns(record.clone());
        let q = SpfQuery {
            ip: "192.0.2.9".parse().unwrap(),
            domain: "sender.example",
            sender: "alice@sender.example",
            helo: "mail.sender.example",
            receiver: "mx.routmail.eu",
            now_unix: 1_800_000_000,
        };
        let out = evaluate(&dns, &q);
        // Limits are hard: evaluation never reports more than the
        // RFC caps without PermError.
        if out.dns_mechanisms > 10 || out.void_lookups > 2 {
            assert_eq!(out.result, SpfResult::PermError);
        }
        let _ = expand_macros(record.trim(), &q, "sender.example", None);
    }
});
