//! rout-edge-activate CLI gate (networkless): validates an
//! image file against a Glance record, a ROUTMF03 root frame
//! and a dm-verity salt hex, printing the 8-leg decision.
//! Witness verification needs pinned keys from ceremony config
//! and is therefore an explicit separate input in the library;
//! this CLI refuses to accept without --witness-verified <n>
//! supplied by the (future) pinned-key verifier step, and says
//! so instead of pretending.
//!
//! Track B kernel zero-disk: input files are read into RAM
//! first, then the full edge-activate sandbox goes on
//! (RLIMIT_CORE=0, dumpable=0, mlockall, NO_NEW_PRIVS,
//! Landlock with no path grants, seccomp-bpf with no socket
//! and no execve), and only then are the hostile bytes
//! parsed. Sandbox failure exits 2 before any parsing; there
//! is no flag or env var to skip it.
#![deny(unsafe_code)]
use rout_edge_tcb::activate::{evaluate, ActivateInputs};
use rout_edge_tcb::glance::parse_glance;
use rout_edge_tcb::routmf03::parse_root_frame;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    // rout-edge-activate <image> <glance.json> <frame.bin>
    //   <salt-hex> <current-epoch> <current-generation>
    //   [--witness-verified N]
    if args.len() < 7 {
        eprintln!("usage: rout-edge-activate <image> <glance.json> <frame.bin> <salt-hex> <cur-epoch> <cur-generation> [--witness-verified N]");
        return ExitCode::from(2);
    }
    let read = |p: &str| std::fs::read(p);
    let (image, glance_b, frame_b) = match (read(&args[1]), read(&args[2]), read(&args[3])) {
        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
        _ => {
            eprintln!("activate: input read failed");
            return ExitCode::from(2);
        }
    };
    // Kernel zero-disk sandbox BEFORE parsing hostile input.
    // Everything needed is already in RAM above; from here
    // the process cannot open a path, create a socket or
    // exec, even if a parser bug is reached.
    match rout_kernel_sandbox::apply(&rout_kernel_sandbox::Profile::edge_activate()) {
        Ok(report) => eprintln!("rout-edge-activate sandbox {report}"),
        Err(e) => {
            eprintln!("activate refused: kernel sandbox: {e}");
            return ExitCode::from(2);
        }
    }
    let salt_hex = &args[4];
    if salt_hex.len() % 2 != 0 || salt_hex.len() > 512 {
        eprintln!("activate: salt hex length");
        return ExitCode::from(2);
    }
    let mut salt: Vec<u8> = Vec::new();
    for i in (0..salt_hex.len()).step_by(2) {
        let hi = rout_edge_tcb::hex_val(salt_hex.as_bytes()[i]);
        let lo = rout_edge_tcb::hex_val(salt_hex.as_bytes()[i + 1]);
        match (hi, lo) {
            (Some(h), Some(l)) => salt.push((h << 4) | l),
            _ => {
                eprintln!("activate: salt hex digit");
                return ExitCode::from(2);
            }
        }
    }
    let cur_epoch: u64 = args[5].parse().unwrap_or(u64::MAX);
    let cur_gen: u64 = args[6].parse().unwrap_or(u64::MAX);
    let mut witness: Option<usize> = None;
    if args.len() == 9 && args[7] == "--witness-verified" {
        witness = args[8].parse().ok();
    }
    let glance = match parse_glance(&glance_b) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("activate refused: glance {}", e.0);
            return ExitCode::from(2);
        }
    };
    let frame = match parse_root_frame(&frame_b) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("activate refused: frame {}", e.0);
            return ExitCode::from(2);
        }
    };
    let d = evaluate(&ActivateInputs {
        frame: &frame,
        glance: &glance,
        image: &image,
        verity_salt: &salt,
        current_epoch: cur_epoch,
        current_generation: cur_gen,
        witness_verified_count: witness,
    });
    // Salt is secret-adjacent: wipe before any exit path below.
    rout_edge_tcb::zeroize_buf::wipe(&mut salt);
    println!(
        "decision legs={}/8 root={} witness={} glance={} image_hash={} verity={} fs={} epoch={} generation={}",
        d.legs_passed(), d.root_quorum, d.witness_quorum, d.glance_match,
        d.image_hash, d.verity_root, d.fs_superblock, d.epoch_advances,
        d.generation_advances
    );
    if d.accepts() {
        println!("activate ACCEPT");
        ExitCode::SUCCESS
    } else {
        eprintln!("activate REFUSED");
        ExitCode::from(2)
    }
}
