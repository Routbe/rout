//! dudect-style timing-leak measurement for the GF(256) / Shamir
//! paths. Two input classes (secret byte 0x00 vs 0xff) are timed
//! interleaved; Welch's t-statistic over per-batch cycle counts
//! must stay below |t| = 4.5 (the dudect threshold). A
//! `--leaky-canary` mode runs a deliberately branchy multiply that
//! MUST be detected (exit 2), proving the harness can see a leak
//! before its silence on the real path means anything.
//!
//! Honest limits: statistical, runner-noise sensitive, and only as
//! good as the batch size. This is an empirical gate next to the
//! branchless construction, not a constant-time proof.

use std::hint::black_box;
use std::time::Instant;

use rout_core_suite::gf256;
use rout_core_suite::shamir::{combine, split};

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    let var = |xs: &[f64], m: f64| {
        xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (xs.len() - 1) as f64
    };
    let (ma, mb) = (mean(a), mean(b));
    let (va, vb) = (var(a, ma), var(b, mb));
    (ma - mb) / ((va / a.len() as f64 + vb / b.len() as f64).sqrt())
}

/// Deliberately leaky multiply: early-exit on zero and a
/// data-dependent loop. The canary must go red.
fn leaky_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let mut acc = 0u8;
    let mut x = a;
    let mut y = b;
    while y != 0 {
        if y & 1 == 1 {
            acc ^= x;
            // Amplify the leak so the canary is unambiguous even on
            // a noisy runner: secret-dependent busy work.
            let mut spin = 0u64;
            for i in 0..20000u64 {
                spin = spin.wrapping_add(i ^ a as u64);
            }
            black_box(spin);
        }
        let hi = x & 0x80;
        x <<= 1;
        if hi != 0 {
            x ^= 0x1b;
        }
        y >>= 1;
    }
    acc
}

fn measure<F: Fn(u8) -> u8>(label: &str, per_batch: usize, f: F) -> f64 {
    const BATCHES: usize = 200;
    let mut class0 = Vec::with_capacity(BATCHES);
    let mut class1 = Vec::with_capacity(BATCHES);
    // Warm-up.
    for i in 0..10_000u32 {
        black_box(f((i & 0xff) as u8));
    }
    for batch in 0..BATCHES {
        // Interleave and alternate order to cancel drift.
        let classes: [(u8, &mut Vec<f64>); 2] = if batch % 2 == 0 {
            [(0x00, &mut class0), (0xff, &mut class1)]
        } else {
            [(0xff, &mut class1), (0x00, &mut class0)]
        };
        for (secret, sink) in classes {
            let start = Instant::now();
            let mut acc = 0u8;
            for i in 0..per_batch {
                acc ^= f(black_box(secret ^ (i as u8 & 1)));
            }
            black_box(acc);
            sink.push(start.elapsed().as_nanos() as f64 / per_batch as f64);
        }
    }
    let t = welch_t(&class0, &class1);
    println!("{label}: Welch t = {t:.2} (|t| < 4.5 required)");
    t
}

fn main() {
    let leaky = std::env::args().any(|a| a == "--leaky-canary");
    if leaky {
        let t = measure("leaky canary gf-mul", 2_000, |s| leaky_mul(s, 0x83));
        if t.abs() >= 4.5 {
            println!("canary RED as required: leak detected");
            std::process::exit(2);
        }
        println!("canary GREEN: harness failed to see a known leak");
        std::process::exit(1);
    }
    let t1 = measure("gf256::mul", 50_000, |s| gf256::mul(s, 0x83));
    let t2 = measure("gf256::inv", 20_000, |s| gf256::inv(s | 1));
    // Whole-path: split+combine a 32-byte secret whose first byte
    // is the class secret.
    let t3 = measure("shamir split+combine 3-of-5 (32B)", 2_000, |s| {
        let mut secret = [0x42u8; 32];
        secret[0] = s;
        let rand = [0x11u8; 64];
        let shares = split(&secret, 3, 5, &rand).unwrap();
        combine(&shares[..3], 3).unwrap()[0]
    });
    if t1.abs() < 4.5 && t2.abs() < 4.5 && t3.abs() < 4.5 {
        println!("dudect PASS: no timing leak detected");
    } else {
        println!("dudect FAIL: timing leak suspected");
        std::process::exit(1);
    }
}
