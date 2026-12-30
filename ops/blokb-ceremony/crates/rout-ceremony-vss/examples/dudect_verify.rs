//! dudect-style timing measurement for `verify_share` (ROUT /
//! Delplanche). Classes: valid share vs forged-in-first-limb vs
//! forged-in-last-limb. Before the Blok B fix, verify_share exited
//! on the first forged limb, so first-vs-last timing differed by
//! whole limb evaluations; it now evaluates every limb. This gate
//! measures that the leak stays closed. Statistical evidence on a
//! noisy runner, not a proof: scalar/point ops are dalek's.
//! Usage: cargo run --release --example dudect_verify
use rout_ceremony_vss::feldman::{deal, verify_share, Share};
use std::hint::black_box;
use std::time::Instant;

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    let var = |xs: &[f64], m: f64| {
        xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (xs.len() - 1) as f64
    };
    let (ma, mb) = (mean(a), mean(b));
    let denom = (var(a, ma) / a.len() as f64 + var(b, mb) / b.len() as f64).sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (ma - mb) / denom
    }
}
fn crop(mut xs: Vec<f64>) -> Vec<f64> {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let keep = xs.len() - xs.len() / 100;
    xs.truncate(keep);
    xs
}
fn main() {
    // Fake seed/randomness, fixed bytes: measurement only.
    let seed = [0x42u8; 64];
    let rand = [0xA5u8; 2 * 4 * 64];
    let (shares, comm) = deal(&seed, 3, 3, &rand).expect("deal");
    let valid = shares[0].clone();
    let mut forged_first: Share = shares[0].clone();
    forged_first.y[0][0] ^= 1;
    let mut forged_last: Share = shares[0].clone();
    let last = forged_last.y.len() - 1;
    forged_last.y[last][0] ^= 1;
    assert!(verify_share(&valid, &comm).is_ok());
    assert!(verify_share(&forged_first, &comm).is_err());
    assert!(verify_share(&forged_last, &comm).is_err());

    const BATCHES: usize = 300;
    const PER_BATCH: usize = 20;
    let classes: [(&str, &Share); 3] = [
        ("valid", &valid),
        ("forged_first", &forged_first),
        ("forged_last", &forged_last),
    ];
    for _ in 0..200 {
        black_box(verify_share(black_box(&valid), black_box(&comm)).is_ok());
    }
    let mut times: [Vec<f64>; 3] = Default::default();
    for batch in 0..BATCHES {
        // Rotate class order per batch to cancel ordering drift.
        for offset in 0..3 {
            let idx = (batch + offset) % 3;
            let start = Instant::now();
            let mut acc = 0usize;
            for _ in 0..PER_BATCH {
                acc += verify_share(black_box(classes[idx].1), black_box(&comm)).is_ok() as usize;
            }
            black_box(acc);
            times[idx].push(start.elapsed().as_nanos() as f64 / PER_BATCH as f64);
        }
    }
    let cropped: Vec<Vec<f64>> = times.into_iter().map(crop).collect();
    for (i, (name, _)) in classes.iter().enumerate() {
        let mean = cropped[i].iter().sum::<f64>() / cropped[i].len() as f64;
        println!(
            "dudect class={name} mean_ns={mean:.0} batches={}",
            cropped[i].len()
        );
    }
    let t_first_last = welch_t(&cropped[1], &cropped[2]);
    let t_valid_forged = welch_t(&cropped[0], &cropped[1]);
    println!("dudect welch_t forged_first_vs_last={t_first_last:.2} valid_vs_forged_first={t_valid_forged:.2} threshold=4.5");
    if t_first_last.abs() >= 4.5 {
        eprintln!("FAIL: first-vs-last limb timing leak");
        std::process::exit(1);
    }
    println!("dudect PASS (statistical, not a proof)");
}
