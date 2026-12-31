#![forbid(unsafe_code)]
//! trackb CLI: emit-fuzz | emit-mutants | emit-tla. Attribution: ROUT / Delplanche.
use std::process::ExitCode;
use trackb::{mutant_traces, ndjson_to_tla, trace_fingerprint, trace_fuzz};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let run = || -> Result<String, String> {
        match args.get(1).map(String::as_str) {
            // emit-fuzz <dir> <count> <seed-base>
            Some("emit-fuzz") => {
                let dir = args.get(2).ok_or("usage: emit-fuzz <dir> <count> <seed-base>")?;
                let count: u64 = args.get(3).ok_or("missing count")?
                    .parse().map_err(|_| "bad count")?;
                let seed_base: u64 = args.get(4).ok_or("missing seed-base")?
                    .parse().map_err(|_| "bad seed-base")?;
                if count == 0 || count > 100_000 {
                    return Err("count out of range 1..=100000".into());
                }
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                let mut manifest = String::from(
                    "# trackb fuzz manifest: name seed events accepts rejects final_epoch final_tier fnv1a64\n");
                let (mut tot_events, mut tot_accepts, mut tot_rejects) = (0usize, 0usize, 0usize);
                for i in 0..count {
                    let seed = seed_base.wrapping_add(i);
                    let (store, stats) = trace_fuzz(seed);
                    let ndjson = store.trace_ndjson();
                    let name = format!("fuzz-{i:04}");
                    std::fs::write(format!("{dir}/{name}.ndjson"), &ndjson)
                        .map_err(|e| e.to_string())?;
                    manifest.push_str(&format!(
                        "{name} {} {} {} {} {} {} {}\n",
                        stats.seed, stats.events, stats.accepts, stats.rejects,
                        stats.final_epoch, stats.final_tier, trace_fingerprint(&ndjson)));
                    tot_events += stats.events;
                    tot_accepts += stats.accepts;
                    tot_rejects += stats.rejects;
                }
                std::fs::write(format!("{dir}/manifest.txt"), &manifest)
                    .map_err(|e| e.to_string())?;
                Ok(format!(
                    "FUZZ TRACES EMITTED count={count} seed_base={seed_base} events={tot_events} accepts={tot_accepts} rejects={tot_rejects}\n"))
            }
            Some("emit-mutants") => {
                let dir = args.get(2).ok_or("usage: emit-mutants <dir>")?;
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                let mut out = String::new();
                for (name, events) in mutant_traces() {
                    let ndjson: String = events.iter().map(|e| e.to_ndjson() + "\n").collect();
                    std::fs::write(format!("{dir}/{name}.ndjson"), &ndjson)
                        .map_err(|e| e.to_string())?;
                    out.push_str(&format!("{name}: {} events (MUTANT, TLC must FAIL)\n", events.len()));
                }
                Ok(out)
            }
            Some("emit-tla") => {
                let ndjson = std::fs::read_to_string(
                    args.get(2).ok_or("usage: emit-tla <trace.ndjson>")?)
                    .map_err(|e| e.to_string())?;
                ndjson_to_tla(&ndjson)
            }
            _ => Err("usage: trackb <emit-fuzz <dir> <count> <seed-base>|emit-mutants <dir>|emit-tla <trace.ndjson>>".into()),
        }
    };
    match run() {
        Ok(out) => { print!("{out}"); ExitCode::SUCCESS }
        Err(e) => { eprintln!("FAIL: {e}"); ExitCode::FAILURE }
    }
}
