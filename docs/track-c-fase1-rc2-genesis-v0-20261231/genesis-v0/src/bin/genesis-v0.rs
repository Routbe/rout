#![forbid(unsafe_code)]
//! genesis-v0 coordinator + status. The coordinator holds NO
//! share: it aggregates public partials only. `status` reports
//! cross-domain leg availability honestly: without a real
//! EU-KMS leg and the owner enclave leg, Genesis is
//! BLOCKED / OWNER-ONLY, whatever a simulation achieved.
use rout_genesis_v0::domain::{
    observed_leg_availability, validate_genesis, GenesisStatus, LegAttestation, LegKind,
};
use rout_genesis_v0::frost::{self, Dealing};
use rout_genesis_v0::{hex_decode, hex_encode, provenance_json, sha256_hex};

fn parse_dealings(text: &str) -> [Dealing; 3] {
    let mut out = Vec::new();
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
    match args.get(1).map(|s| s.as_str()) {
        Some("status") => {
            let mut legs = Vec::new();
            for (i, (kind, avail, note)) in observed_leg_availability().iter().enumerate() {
                println!("leg {:?}: available={} ({})", kind, avail, note);
                legs.push(LegAttestation {
                    leg: *kind,
                    domain_id: format!("observed-{i}"),
                    participant_id: (i + 1) as u64,
                    shares_held: 1,
                    really_available: *avail,
                });
            }
            match validate_genesis(&legs) {
                Ok(GenesisStatus::ReadyCrossDomain) => {
                    println!("GENESIS READY cross-domain-genesis-v0")
                }
                Ok(GenesisStatus::BlockedOwnerOnly) => {
                    println!("GENESIS BLOCKED/OWNER-ONLY: real EU-KMS leg + owner enclave leg required; simulation is not genesis")
                }
                Err(e) => println!("GENESIS REFUSED: {e}"),
            }
            let _ = LegKind::SandboxAgent;
        }
        Some("aggregate") => {
            // aggregate --dealings F --nonces F --partials F --signers A,B --msg F
            let arg = |name: &str| {
                args.windows(2)
                    .find(|w| w[0] == name)
                    .map(|w| w[1].clone())
                    .unwrap()
            };
            let dealings = parse_dealings(&std::fs::read_to_string(arg("--dealings")).unwrap());
            let signers_v: Vec<u64> = arg("--signers")
                .split(',')
                .map(|s| s.parse().unwrap())
                .collect();
            let signers = [signers_v[0], signers_v[1]];
            let mut commits = [([0u8; 32], [0u8; 32]); 2];
            for line in std::fs::read_to_string(arg("--nonces"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
            {
                let f: Vec<&str> = line.split_whitespace().collect();
                let nid: u64 = f[0].parse().unwrap();
                if let Some(k) = signers.iter().position(|s| *s == nid) {
                    commits[k] = (
                        hex_decode(f[1]).unwrap().try_into().unwrap(),
                        hex_decode(f[2]).unwrap().try_into().unwrap(),
                    );
                }
            }
            let mut partials = [[0u8; 32]; 2];
            for line in std::fs::read_to_string(arg("--partials"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
            {
                let f: Vec<&str> = line.split_whitespace().collect();
                let nid: u64 = f[0].parse().unwrap();
                let k = signers.iter().position(|s| *s == nid).unwrap();
                partials[k] = hex_decode(f[1]).unwrap().try_into().unwrap();
            }
            let msg = std::fs::read(arg("--msg")).unwrap();
            let gpk = frost::group_pk(&dealings).unwrap();
            let share_pks = [
                frost::share_pk(&dealings, signers[0]).unwrap(),
                frost::share_pk(&dealings, signers[1]).unwrap(),
            ];
            let sig =
                frost::aggregate(signers, &commits, &share_pks, &partials, &gpk, &msg).unwrap();
            assert!(frost::verify(&gpk, &msg, &sig));
            println!(
                "PASS coordinator aggregate (public data only) group_pk={} sig={}",
                hex_encode(&gpk),
                hex_encode(&sig)
            );
            println!(
                "provenance.json {}",
                provenance_json(
                    &sha256_hex(&msg),
                    &["builder-a", "builder-b"],
                    1_767_225_600
                )
            );
        }
        _ => {
            eprintln!("usage: genesis-v0 status|aggregate ...");
            std::process::exit(2);
        }
    }
}
