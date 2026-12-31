#![forbid(unsafe_code)]
//! rout-verify: strict Ed25519 verification CLI.
//! Usage: rout-verify ed25519 <pk-hex> <msg-file> <sig-hex>
//! Exit 0 + PASS, exit 1 + FAIL. No signing capability.
use rout_genesis_v0::hex_decode;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 || args[1] != "ed25519" {
        eprintln!("usage: rout-verify ed25519 <pk-hex> <msg-file> <sig-hex>");
        std::process::exit(2);
    }
    let pk: [u8; 32] = hex_decode(&args[2])
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| {
            eprintln!("FAIL bad pk hex");
            std::process::exit(1)
        });
    let sig: [u8; 64] = hex_decode(&args[4])
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| {
            eprintln!("FAIL bad sig hex");
            std::process::exit(1)
        });
    let msg = std::fs::read(&args[3]).unwrap_or_else(|e| {
        eprintln!("FAIL read msg: {e}");
        std::process::exit(1)
    });
    if rout_genesis_v0::frost::verify(&pk, &msg, &sig) {
        println!("PASS ed25519 strict verify ({} bytes)", msg.len());
    } else {
        println!("FAIL ed25519 strict verify");
        std::process::exit(1);
    }
}
