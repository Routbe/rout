//! CLI front-end: verify DER files + a raw report against explicit policy.
//! Exit 0 = PASS, 1 = verification FAIL, 2 = usage/IO error. No network,
//! no clock access (now is an argument), no implicit trust anchors.
#![forbid(unsafe_code)]

use rout_sev_snp_verifier::{verify, Policy, Tcb};
use std::process::ExitCode;

fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: rout-sev-snp-verifier --ark ark.der --ask ask.der --vcek vcek.der \
         --report report.bin --ark-spki-sha256 HEX64 --measurement HEX96 \
         --dm-verity-root HEX64 --nonce HEX64 --min-tcb BL,TEE,SNP,UCODE \
         --now UNIX [--chip-id HEX128] [--max-vmpl N] [--allow-smt]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |name: &str| -> Option<String> {
        args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
    };
    let (Some(ark_p), Some(ask_p), Some(vcek_p), Some(rep_p)) =
        (get("--ark"), get("--ask"), get("--vcek"), get("--report"))
    else {
        return usage();
    };
    let (Some(pin), Some(measurement), Some(root), Some(nonce), Some(tcb_s), Some(now_s)) = (
        get("--ark-spki-sha256").and_then(|s| hex::<32>(&s)),
        get("--measurement").and_then(|s| hex::<48>(&s)),
        get("--dm-verity-root").and_then(|s| hex::<32>(&s)),
        get("--nonce").and_then(|s| hex::<32>(&s)),
        get("--min-tcb"),
        get("--now"),
    ) else {
        return usage();
    };
    let tcb_parts: Vec<u8> = match tcb_s
        .split(',')
        .map(|p| p.parse::<u8>())
        .collect::<Result<Vec<u8>, _>>()
    {
        Ok(v) if v.len() == 4 => v,
        _ => return usage(),
    };
    let Ok(now_unix) = now_s.parse::<i64>() else {
        return usage();
    };
    let chip_id = match get("--chip-id") {
        Some(s) => match hex::<64>(&s) {
            Some(c) => Some(c),
            None => return usage(),
        },
        None => None,
    };
    let max_vmpl = match get("--max-vmpl") {
        Some(s) => match s.parse::<u32>() {
            Ok(v) => v,
            Err(_) => return usage(),
        },
        None => 0,
    };
    let read = |p: &str| std::fs::read(p);
    let (Ok(ark), Ok(ask), Ok(vcek), Ok(report)) =
        (read(&ark_p), read(&ask_p), read(&vcek_p), read(&rep_p))
    else {
        eprintln!("IO error reading inputs");
        return ExitCode::from(2);
    };
    let policy = Policy {
        ark_spki_sha256: pin,
        min_tcb: Tcb {
            boot_loader: tcb_parts[0],
            tee: tcb_parts[1],
            fmc: 0,
            snp: tcb_parts[2],
            microcode: tcb_parts[3],
        },
        expected_measurement: measurement,
        dm_verity_root_hash: root,
        binding_nonce: nonce,
        expected_chip_id: chip_id,
        now_unix,
        max_vmpl,
        allow_smt: args.iter().any(|a| a == "--allow-smt"),
    };
    match verify(&ark, &ask, &vcek, &report, &policy) {
        Ok(v) => {
            println!(
                "PASS version={} vmpl={} reported_tcb=bl{} tee{} snp{} ucode{}",
                v.version,
                v.vmpl,
                v.reported_tcb.boot_loader,
                v.reported_tcb.tee,
                v.reported_tcb.snp,
                v.reported_tcb.microcode
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("FAIL {e:?}");
            ExitCode::from(1)
        }
    }
}
