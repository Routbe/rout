//! Processes N synthetic mails purely in RAM. Prints one summary line to
//! stdout (fd 1) and nothing else. Modes for chaos harness:
//!   zerodisk_bench [N]            normal
//!   zerodisk_bench [N] slow       1ms/mail (SIGKILL window)
//!   zerodisk_bench [N] alloc MB   allocate+touch MB (OOM window)
use rout_fase2_seams::mail_router::{synthetic_mail, Router};
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(10_000);
    let mode = args.get(2).map(|s| s.as_str()).unwrap_or("");
    if mode == "alloc" {
        let mb: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(512);
        let mut v = vec![0u8; mb * 1024 * 1024];
        for i in (0..v.len()).step_by(4096) {
            v[i] = 1;
        }
        println!(
            "alloc_touched_mb={} sum={}",
            mb,
            v.iter().map(|b| *b as u64).sum::<u64>()
        );
        return;
    }
    let mut r = Router::new();
    for i in 0..n {
        let msg = synthetic_mail(i);
        r.process(&msg);
        if mode == "slow" {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    println!(
        "processed={} forwarded={} rejected={} bytes={} chain={}",
        r.processed,
        r.forwarded,
        r.rejected,
        r.bytes,
        r.chain_hex()
    );
}
