//! dudect-style timing-leak gate for the kr2 secret-dependent
//! comparisons: committing-tag compare, canonical-unpad pad
//! scan, and kid selection. Same method/threshold as
//! crates/rout-crypto-core/examples/dudect_ct.rs (Reparaz et
//! al.: two interleaved classes, Welch's t, top 1% cropped,
//! |t| < 4.5), with a leaky canary that MUST go red.
//!
//! Class design (the part that decides whether this measures
//! anything): both classes must take the same public path and
//! produce the same public outcome, differing only in WHERE a
//! secret-dependent mismatch sits. Valid-vs-invalid would
//! measure the intended early refusal, not a leak.
//! - tag: committing tag wrong in byte 0 vs byte 31. Both
//!   refuse before decryption; a byte-wise early-exit compare
//!   separates them, `subtle::ConstantTimeEq` must not.
//! - unpad: validly sealed frame, non-zero pad at the first vs
//!   last pad byte. Both refuse after AEAD open; the pad scan
//!   folds every byte (kr2::unframe_plaintext), an `any()`
//!   early-exit scan separates them. This gate is why that
//!   scan is a fold, not `any()`.
//! - kid: v1-labelled vs v2-labelled value, both tag-mismatch
//!   refusals under their own kid material. Kid is public wire
//!   metadata; this proves kid selection adds no measurable
//!   asymmetry beyond the public label itself.
//!
//! Honest limits: statistical evidence on a noisy CI runner,
//! not a proof; structural guarantee is the constant-time code
//! shape. `--leaky-canary` exits 2 when the artificial leak is
//! detected (CI asserts that red), `--self-test` inverts it.
#![forbid(unsafe_code)]

use rout_key_broker::kr2::{
    frame_plaintext, fuzz_unframe, open_context, seal_context_deterministic, Kid, Kr2Context,
    Padding,
};
use std::hint::black_box;
use std::time::Instant;

const BATCHES: usize = 400;
const PER_BATCH: usize = 100;
const THRESHOLD: f64 = 4.5;
const MATERIAL: &[u8] = b"222222222222222222222222222222222222222222222222";
const MATERIAL_V1: &[u8] = b"111111111111111111111111111111111111111111111111";

fn ctx() -> Kr2Context<'static> {
    Kr2Context {
        schema_ver: 1,
        table: "subscribers",
        column: "email_enc",
        row_id: "row-1",
        subject_id: "owner-a",
        purpose: "rout-subscriber-aes",
    }
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    let var = |xs: &[f64], m: f64| {
        xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (xs.len() - 1) as f64
    };
    let (ma, mb) = (mean(a), mean(b));
    let denom = (var(a, ma) / a.len() as f64 + var(b, mb) / b.len() as f64).sqrt();
    if denom == 0.0 {
        return 0.0;
    }
    (ma - mb) / denom
}

fn crop(mut xs: Vec<f64>) -> Vec<f64> {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let keep = xs.len() - xs.len() / 100;
    xs.truncate(keep);
    xs
}

/// Time two equal-shape input pools interleaved; the closure
/// returns the public outcome (must be identical per class).
fn measure<F: Fn(&[u8], &str) -> bool>(
    name: &str,
    pool_a: &[Vec<u8>],
    pool_b: &[Vec<u8>],
    iv: &str,
    run: F,
) -> f64 {
    assert_eq!(pool_a.len(), pool_b.len());
    for _ in 0..2_000 {
        black_box(run(black_box(&pool_a[0]), black_box(iv)));
    }
    let (mut class_a, mut class_b) = (Vec::new(), Vec::new());
    for batch in 0..BATCHES {
        for class in 0..2 {
            let a_class = (batch % 2 == 0) == (class == 0);
            let pool = if a_class { pool_a } else { pool_b };
            let start = Instant::now();
            let mut acc = false;
            for i in 0..PER_BATCH {
                acc ^= run(black_box(&pool[i % pool.len()]), black_box(iv));
            }
            black_box(acc);
            let per = start.elapsed().as_nanos() as f64 / PER_BATCH as f64;
            if a_class {
                class_a.push(per);
            } else {
                class_b.push(per);
            }
        }
    }
    let (a, b) = (crop(class_a), crop(class_b));
    let t = welch_t(&a, &b);
    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    println!(
        "dudect name={name:?} welch_t={t:.2} threshold={THRESHOLD} mean_a_ns={:.0} mean_b_ns={:.0} verdict={}",
        mean(&a),
        mean(&b),
        if t.abs() < THRESHOLD { "pass" } else { "leak" }
    );
    t
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
fn b64_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(4) {
        let pad = chunk.iter().filter(|c| **c == b'=').count();
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            if *c != b'=' {
                n |= (val(*c) as u32) << (18 - 6 * i);
            }
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let canary = args.iter().any(|a| a == "--leaky-canary");
    let self_test = args.iter().any(|a| a == "--self-test");
    if canary || self_test {
        // Artificial early-exit compare with per-byte spin: the
        // shape of bug this gate exists to catch.
        let secret = vec![b"A".repeat(32); 64];
        let early = vec![format!("B{}", "A".repeat(31)).into_bytes(); 64];
        let late = vec![format!("{}B", "A".repeat(31)).into_bytes(); 64];
        let t = measure(
            "leaky-canary early-vs-late mismatch (must go red)",
            &early,
            &late,
            "",
            |cand, _| {
                let (a, b) = (secret[0].as_slice(), cand);
                for i in 0..a.len() {
                    if a[i] != b[i] {
                        return false;
                    }
                    let mut spin = 0u64;
                    for j in 0..2_000 {
                        spin = spin.wrapping_add(j ^ i as u64);
                    }
                    black_box(spin);
                }
                true
            },
        );
        let detected = t.abs() >= THRESHOLD;
        if canary {
            if detected {
                eprintln!(
                    "CANARY RED as required: artificial leak detected (|t|={:.2})",
                    t.abs()
                );
                std::process::exit(2);
            }
            eprintln!(
                "CANARY BROKEN: harness missed artificial leak (|t|={:.2})",
                t.abs()
            );
            std::process::exit(3);
        }
        if !detected {
            eprintln!("FAIL: harness missed artificial leak (|t|={:.2})", t.abs());
            std::process::exit(1);
        }
        println!("PASS: artificial leak detected, harness is sensitive");
        return;
    }

    let nonce = [7u8; 12];
    let sealed = seal_context_deterministic(
        MATERIAL,
        Kid::V2,
        "rout-subscriber-aes",
        Padding::Padme,
        &ctx(),
        &nonce,
        "ann@example.org",
    )
    .unwrap();
    let body = b64_decode(sealed.ciphertext.split(".s1.").nth(1).unwrap());
    let tag_at = body.len() - 32;
    let tamper = |at: usize| {
        let mut b = body.clone();
        b[at] ^= 1;
        format!("kr2.v2.s1.{}", b64_encode(&b))
    };
    // Tag classes: mismatch at tag byte 0 vs byte 31.
    let tag_early = vec![tamper(tag_at).into_bytes(); 64];
    let tag_late = vec![tamper(body.len() - 1).into_bytes(); 64];
    // Kid classes: same tampered body under v1 vs v2 label,
    // each refused by its own kid's committing tag.
    let kid_v1 = vec![tamper(tag_at).replace("kr2.v2.", "kr2.v1.").into_bytes(); 64];
    let kid_v2 = tag_early.clone();

    let mut failures = 0;
    let open_v2 = |ct: &[u8], iv: &str| {
        open_context(
            MATERIAL,
            Kid::V2,
            "rout-subscriber-aes",
            Padding::Padme,
            &ctx(),
            std::str::from_utf8(ct).unwrap(),
            iv,
        )
        .is_ok()
    };
    if measure(
        "kr2 committing-tag mismatch byte0-vs-byte31",
        &tag_early,
        &tag_late,
        &sealed.iv,
        open_v2,
    )
    .abs()
        >= THRESHOLD
    {
        failures += 1;
    }
    // Kid: dispatch on the public label exactly as main.rs does.
    let open_kid = |ct: &[u8], iv: &str| {
        let ct = std::str::from_utf8(ct).unwrap();
        if ct.starts_with("kr2.v1.") {
            open_context(
                MATERIAL_V1,
                Kid::V1,
                "rout-subscriber-aes",
                Padding::Padme,
                &ctx(),
                ct,
                iv,
            )
            .is_ok()
        } else {
            open_context(
                MATERIAL,
                Kid::V2,
                "rout-subscriber-aes",
                Padding::Padme,
                &ctx(),
                ct,
                iv,
            )
            .is_ok()
        }
    };
    if measure(
        "kr2 kid v1-vs-v2 tag refusal",
        &kid_v1,
        &kid_v2,
        &sealed.iv,
        open_kid,
    )
    .abs()
        >= THRESHOLD
    {
        failures += 1;
    }
    // Unpad classes: canonical frame, non-zero pad byte at the
    // first vs last pad position. Both refuse; an early-exit
    // pad scan separates them, the fold must not.
    let framed = frame_plaintext("ann@example.org", Padding::Padme).unwrap();
    let pad_start = 4 + "ann@example.org".len();
    let mut pad_first = framed.clone();
    pad_first[pad_start] = 1;
    let mut pad_last = framed;
    let last = pad_last.len() - 1;
    pad_last[last] = 1;
    let unpad_a = vec![pad_first; 64];
    let unpad_b = vec![pad_last; 64];
    if measure(
        "kr2 unpad non-zero pad first-vs-last",
        &unpad_a,
        &unpad_b,
        "",
        // Amplified x200: one 64-byte unpad is ~16 ns, below
        // timer resolution; the fold shape is what is measured.
        |framed, _| {
            let mut ok = false;
            for _ in 0..200 {
                ok ^= fuzz_unframe(black_box(framed), Padding::Padme).is_ok();
            }
            ok
        },
    )
    .abs()
        >= THRESHOLD
    {
        failures += 1;
    }

    if failures > 0 {
        eprintln!("FAIL: {failures} kr2 comparison(s) leaked timing (|t| >= {THRESHOLD})");
        std::process::exit(1);
    }
    println!("PASS: no kr2 timing leak detected at |t| < {THRESHOLD} (statistical, CI runner)");
}
