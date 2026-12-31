#![forbid(unsafe_code)]
//! genesis-leg: runs exactly ONE cross-domain leg in this
//! process. Refuses multi-leg invocation. Own seed is generated
//! inside this leg (OS urandom, or --seed-hex for rehearsal
//! determinism) and stored only in this leg's state dir, which
//! in production is the leg domain's KMS/enclave custody —
//! never shared with another leg or the coordinator.
//!
//! Commands:
//!   genesis-leg init    --id N --leg KIND --state DIR
//!   genesis-leg deal    --state DIR --peer-pks FILE --out FILE
//!   genesis-leg nonce   --state DIR --msg FILE --out FILE
//!   genesis-leg partial --state DIR --dealings FILE --nonces FILE
//!                       --signers A,B --msg FILE --out FILE
use rout_genesis_v0::frost::{Dealing, Participant};
use rout_genesis_v0::{hex_decode, hex_encode};
use std::path::{Path, PathBuf};

fn arg(args: &[String], name: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| {
            eprintln!("missing {name}");
            std::process::exit(2)
        })
}
fn read_hex32(path: &Path) -> [u8; 32] {
    let t = std::fs::read_to_string(path).unwrap();
    hex_decode(t.trim()).unwrap().try_into().unwrap()
}
fn urandom32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut buf)
        .unwrap();
    buf
}
fn load_participant(state: &Path) -> (u64, String, Participant, [u8; 32]) {
    let id: u64 = std::fs::read_to_string(state.join("id"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let leg = std::fs::read_to_string(state.join("leg"))
        .unwrap()
        .trim()
        .to_string();
    let seed = read_hex32(&state.join("seed.hex"));
    let nonce_seed = read_hex32(&state.join("nonce-seed.hex"));
    (id, leg, Participant::new(id, &seed).unwrap(), nonce_seed)
}
fn parse_dealings(text: &str) -> [Dealing; 3] {
    // lines: dealer c0 c1 eph1 ct1 eph2 ct2 eph3 ct3 (hex)
    let mut out: Vec<Dealing> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let h = |s: &str| -> [u8; 32] { hex_decode(s).unwrap().try_into().unwrap() };
        out.push(Dealing {
            dealer_id: f[0].parse().unwrap(),
            commitments: [h(f[1]), h(f[2])],
            sealed: [(h(f[3]), h(f[4])), (h(f[5]), h(f[6])), (h(f[7]), h(f[8]))],
        });
    }
    out.try_into().map_err(|_| "need 3 dealings").unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if std::env::var("ROUT_LEG_COUNT")
        .map(|v| v != "1")
        .unwrap_or(false)
    {
        eprintln!("REFUSED: one leg per process/domain");
        std::process::exit(1);
    }
    match args.get(1).map(|s| s.as_str()) {
        Some("init") => {
            let id: u64 = arg(&args, "--id").parse().unwrap();
            let leg = arg(&args, "--leg");
            if leg == "sandbox-agent" {
                eprintln!("REFUSED: sandbox/agent forbidden as share holder");
                std::process::exit(1);
            }
            let state = PathBuf::from(arg(&args, "--state"));
            std::fs::create_dir_all(&state).unwrap();
            let seed = if args.windows(2).any(|w| w[0] == "--seed-hex") {
                hex_decode(&arg(&args, "--seed-hex"))
                    .unwrap()
                    .try_into()
                    .unwrap()
            } else {
                urandom32()
            };
            let nonce_seed = urandom32();
            std::fs::write(state.join("id"), format!("{id}\n")).unwrap();
            std::fs::write(state.join("leg"), format!("{leg}\n")).unwrap();
            std::fs::write(state.join("seed.hex"), format!("{}\n", hex_encode(&seed))).unwrap();
            std::fs::write(
                state.join("nonce-seed.hex"),
                format!("{}\n", hex_encode(&nonce_seed)),
            )
            .unwrap();
            let p = Participant::new(id, &seed).unwrap();
            std::fs::write(
                state.join("transport-pk.hex"),
                format!("{}\n", hex_encode(&p.transport_pk)),
            )
            .unwrap();
            println!(
                "PASS leg {id} ({leg}) init, transport_pk={}",
                hex_encode(&p.transport_pk)
            );
        }
        Some("deal") => {
            let state = PathBuf::from(arg(&args, "--state"));
            let (_id, _leg, p, _ns) = load_participant(&state);
            let pks_text = std::fs::read_to_string(arg(&args, "--peer-pks")).unwrap();
            let mut pks = [[0u8; 32]; 3];
            for (i, line) in pks_text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .enumerate()
            {
                pks[i] = hex_decode(line.trim()).unwrap().try_into().unwrap();
            }
            let eph = [urandom32(), urandom32(), urandom32()];
            let d = p.deal(&pks, &eph).unwrap();
            let mut line = format!(
                "{} {} {}",
                d.dealer_id,
                hex_encode(&d.commitments[0]),
                hex_encode(&d.commitments[1])
            );
            for (e, c) in d.sealed {
                line += &format!(" {} {}", hex_encode(&e), hex_encode(&c));
            }
            std::fs::write(arg(&args, "--out"), format!("{line}\n")).unwrap();
            println!(
                "PASS leg {} dealing published (sealed shares only)",
                d.dealer_id
            );
        }
        Some("nonce") => {
            let state = PathBuf::from(arg(&args, "--state"));
            let (id, _leg, p, _old) = load_participant(&state);
            // Fresh nonce seed per session, stored only in-domain
            // until partial consumes and rotates it (no reuse).
            let ns = urandom32();
            std::fs::write(
                state.join("nonce-seed.hex"),
                format!("{}\n", hex_encode(&ns)),
            )
            .unwrap();
            let msg = std::fs::read(arg(&args, "--msg")).unwrap();
            let (d, e) = p.nonce_commitments(&ns, &msg);
            std::fs::write(
                arg(&args, "--out"),
                format!("{id} {} {}\n", hex_encode(&d), hex_encode(&e)),
            )
            .unwrap();
            println!("PASS leg {id} nonce commitments published");
        }
        Some("partial") => {
            let state = PathBuf::from(arg(&args, "--state"));
            let (id, _leg, mut p, ns) = load_participant(&state);
            let dealings =
                parse_dealings(&std::fs::read_to_string(arg(&args, "--dealings")).unwrap());
            p.assemble_own_share(&dealings).unwrap();
            let msg = std::fs::read(arg(&args, "--msg")).unwrap();
            let signers_v: Vec<u64> = arg(&args, "--signers")
                .split(',')
                .map(|s| s.parse().unwrap())
                .collect();
            let signers = [signers_v[0], signers_v[1]];
            let mut commits = [([0u8; 32], [0u8; 32]); 2];
            for line in std::fs::read_to_string(arg(&args, "--nonces"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
            {
                let f: Vec<&str> = line.split_whitespace().collect();
                let nid: u64 = f[0].parse().unwrap();
                let k = if signers[0] == nid { 0 } else { 1 };
                commits[k] = (
                    hex_decode(f[1]).unwrap().try_into().unwrap(),
                    hex_decode(f[2]).unwrap().try_into().unwrap(),
                );
            }
            let gpk = rout_genesis_v0::frost::group_pk(&dealings).unwrap();
            let z = p.partial_sign(&ns, signers, &commits, &gpk, &msg).unwrap();
            // Consume nonce seed: rotate so it can never sign again.
            std::fs::write(
                state.join("nonce-seed.hex"),
                format!("{}\n", hex_encode(&urandom32())),
            )
            .unwrap();
            std::fs::write(arg(&args, "--out"), format!("{id} {}\n", hex_encode(&z))).unwrap();
            println!("PASS leg {id} own share assembled in-domain, partial published");
        }
        _ => {
            eprintln!("usage: genesis-leg init|deal|nonce|partial ...");
            std::process::exit(2);
        }
    }
}
