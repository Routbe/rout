//! Zero-disk mail router core: messages live only in RAM, are hashed,
//! routed and dropped. This module performs no IO at all; the strace gate
//! (scripts/zero_disk_gate.sh) proves the binary writes no regular file.
use crate::hash::sha256;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Forward,
    Reject(&'static str),
}
pub struct Router {
    pub processed: u64,
    pub forwarded: u64,
    pub rejected: u64,
    pub bytes: u64,
    chain: [u8; 32],
}
impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}
impl Router {
    pub fn new() -> Self {
        Self {
            processed: 0,
            forwarded: 0,
            rejected: 0,
            bytes: 0,
            chain: [0; 32],
        }
    }
    pub fn process(&mut self, msg: &[u8]) -> Decision {
        self.processed += 1;
        self.bytes += msg.len() as u64;
        let mut m = Vec::with_capacity(32 + msg.len());
        m.extend_from_slice(&self.chain);
        m.extend_from_slice(msg);
        self.chain = sha256(&m);
        let head = &msg[..msg.len().min(8192)];
        let text = String::from_utf8_lossy(head);
        let d = if msg.is_empty() {
            Decision::Reject("empty")
        } else if msg.len() > 25 * 1024 * 1024 {
            Decision::Reject("too-large")
        } else if !text.contains("\r\n\r\n") && !text.contains("\n\n") {
            Decision::Reject("no-header-terminator")
        } else if !text
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("from:"))
        {
            Decision::Reject("no-from")
        } else {
            Decision::Forward
        };
        match d {
            Decision::Forward => self.forwarded += 1,
            Decision::Reject(_) => self.rejected += 1,
        }
        d
    }
    pub fn chain_hex(&self) -> String {
        crate::hash::hex(&self.chain)
    }
}
/// Deterministic synthetic mail (no disk, no entropy source needed).
pub fn synthetic_mail(i: u64) -> Vec<u8> {
    format!("From: sender{i}@example.invalid\r\nTo: rcpt{}@routmail.eu\r\nSubject: fase2-{i}\r\nMessage-ID: <{i}@example.invalid>\r\n\r\nbody {i} {}\r\n",
        i % 97, "x".repeat((i % 512) as usize)).into_bytes()
}
