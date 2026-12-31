//! Reads armored or binary OpenPGP from a file path argument (interop
//! harness input), prints version/fingerprint per key packet.
use rout_fase2_seams::openpgp::{classify, dearmor, key_info, parse_packets};
fn main() {
    let path = std::env::args().nth(1).expect("path");
    let raw = std::fs::read(&path).expect("read");
    let (data, crc) = match std::str::from_utf8(&raw) {
        Ok(t) if t.contains("-----BEGIN") => {
            let (d, c) = dearmor(t).expect("dearmor");
            (d, c)
        }
        _ => (raw, false),
    };
    let packets = parse_packets(&data).expect("parse");
    println!("packets={} crc_verified={}", packets.len(), crc);
    for p in &packets {
        match key_info(p) {
            Ok(k) => println!(
                "key version={} algo={} subkey={} fingerprint={}",
                k.version, k.algo, k.is_subkey, k.fingerprint
            ),
            Err(_) => println!("packet tag={} class={:?}", p.tag, classify(p)),
        }
    }
}
