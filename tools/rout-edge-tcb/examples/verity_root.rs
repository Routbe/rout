//! Print dm-verity root + sha256 for an image file.
//! Usage: verity_root <image> <salt-hex>
use rout_edge_tcb::*;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = std::fs::read(&args[1]).expect("image");
    let salt_hex = &args[2];
    let mut salt = Vec::new();
    for i in (0..salt_hex.len()).step_by(2) {
        let h = hex_val(salt_hex.as_bytes()[i]).expect("salt hex");
        let l = hex_val(salt_hex.as_bytes()[i + 1]).expect("salt hex");
        salt.push((h << 4) | l);
    }
    println!("sha256={}", to_hex(&sha256(&img)));
    println!(
        "verity_root={}",
        to_hex(&verity::root_hash(&img, &salt).expect("verity root"))
    );
}
