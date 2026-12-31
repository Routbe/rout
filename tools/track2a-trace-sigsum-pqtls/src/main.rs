#![forbid(unsafe_code)]
//! track2a CLI: emit-traces | emit-tla | verify-sigsum. Attribution: ROUT / Delplanche.
use std::process::ExitCode;
use track2a::{mutant_traces, ndjson_to_tla, parse_fixture, trace_activate_tuf, trace_chaos, trace_happy, verify_sigsum};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let run = || -> Result<String, String> {
        match args.get(1).map(String::as_str) {
            Some("emit-traces") => {
                let dir = args.get(2).ok_or("usage: emit-traces <dir>")?;
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                let traces = [
                    ("happy-ratchet", trace_happy().trace_ndjson()),
                    ("chaos-policy-v2", trace_chaos(0x524f_5554_0000_0001).trace_ndjson()),
                    ("activate-tuf", trace_activate_tuf().trace_ndjson()),
                ];
                let mut out = String::new();
                for (name, ndjson) in traces {
                    std::fs::write(format!("{dir}/{name}.ndjson"), &ndjson).map_err(|e| e.to_string())?;
                    out.push_str(&format!("{name}: {} events\n", ndjson.lines().count()));
                }
                for (name, events) in mutant_traces() {
                    let ndjson: String = events.iter().map(|e| e.to_ndjson() + "\n").collect();
                    std::fs::write(format!("{dir}/{name}.ndjson"), &ndjson).map_err(|e| e.to_string())?;
                    out.push_str(&format!("{name}: {} events (MUTANT, TLC must FAIL)\n", events.len()));
                }
                Ok(out)
            }
            Some("emit-tla") => {
                let ndjson = std::fs::read_to_string(args.get(2).ok_or("usage: emit-tla <trace.ndjson>")?)
                    .map_err(|e| e.to_string())?;
                ndjson_to_tla(&ndjson)
            }
            Some("verify-sigsum") => {
                let text = std::fs::read_to_string(args.get(2).ok_or("usage: verify-sigsum <fixture>")?)
                    .map_err(|e| e.to_string())?;
                let fixture = parse_fixture(&text)?;
                let report = verify_sigsum(&fixture)?;
                Ok(format!(
                    "SIGSUM OFFLINE VERIFY PASS\norigin={}\nsize={}\nwitnesses_verified={} ({})\ncosignatures_present={}\ninclusion=PASS consistency=PASS log_signature=PASS\nhardware_claim=false submission=BLOCKED (no submitter key / DNS domain hint; Zero-Muse-Key)\n",
                    report.origin,
                    report.size,
                    report.witnesses_verified.len(),
                    report.witnesses_verified.join(", "),
                    report.cosignatures_present
                ))
            }
            _ => Err("usage: track2a <emit-traces <dir>|emit-tla <trace.ndjson>|verify-sigsum <fixture>>".into()),
        }
    };
    match run() {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}
