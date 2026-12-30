//! Deterministic FAKE Feldman vectors for the independent Python
//! cross-check (`tools/feldman_python_verify.py`). xorshift64* with a
//! fixed seed: test data only, never key material. Emits one JSON
//! line per case: shape, seed, dealer randomness, shares, commitments
//! (hex). Usage: `cargo run --release --example feldman_vectors -- 10000`
use rout_ceremony_vss::feldman::deal;

struct Rng(u64);
impl Rng {
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
            })
            .collect()
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn main() {
    let count: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(10_000);
    let mut rng = Rng(0x000B_10CB_2026_1230);
    let mut emitted = 0usize;
    let mut case = 0usize;
    while emitted < count {
        let (k, n) = match case % 6 {
            0 => (3u8, 5u8),
            1 => (2, 5),
            2 => (3, 3),
            _ => (2, 3),
        };
        let seed_len = [16usize, 32, 32, 64][case % 4];
        let seed = rng.bytes(seed_len);
        let rand = rng.bytes((k as usize - 1) * (seed_len / 16) * 64);
        case += 1;
        // Degenerate dealing (zero limb/coefficient) is refused by
        // deal(); skip it deterministically on both sides by simply
        // not emitting — Python verifies emitted vectors only.
        let Ok((shares, comm)) = deal(&seed, k, n, &rand) else {
            continue;
        };
        let shares_json: Vec<String> = shares
            .iter()
            .map(|s| {
                let ys: Vec<String> = s.y.iter().map(|y| format!("\"{}\"", hex(y))).collect();
                format!("{{\"x\":{},\"y\":[{}]}}", s.x, ys.join(","))
            })
            .collect();
        let comm_json: Vec<String> = comm
            .limbs
            .iter()
            .map(|row| {
                let cs: Vec<String> = row.iter().map(|c| format!("\"{}\"", hex(c))).collect();
                format!("[{}]", cs.join(","))
            })
            .collect();
        println!(
            "{{\"case\":{emitted},\"k\":{k},\"n\":{n},\"seed\":\"{}\",\"randomness\":\"{}\",\"shares\":[{}],\"commitments\":[{}]}}",
            hex(&seed),
            hex(&rand),
            shares_json.join(","),
            comm_json.join(",")
        );
        emitted += 1;
    }
}
