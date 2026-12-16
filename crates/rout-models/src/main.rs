//! Prints model metrics as JSON lines; exits non-zero on violation.
use rout_models::all_reports;

fn main() {
    let mut failed = false;
    for (name, r) in all_reports() {
        println!(
            "{{\"model\":\"{name}\",\"states\":{},\"transitions\":{},\"max_depth\":{},\"violation\":{}}}",
            r.states,
            r.transitions,
            r.max_depth,
            match r.violation {
                Some((v, d)) => format!("\"{v}@{d}\""),
                None => "null".to_string(),
            }
        );
        failed |= r.violation.is_some();
    }
    if failed {
        std::process::exit(1);
    }
}
