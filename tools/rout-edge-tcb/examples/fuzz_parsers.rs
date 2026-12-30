//! Deterministic mutational fuzz over every edge parser.
//! Usage: fuzz_parsers [iterations] [seed]
//! Default 2,000,000 iterations round-robin over 8 parsers.
//! Any panic = process abort (panic=abort in release) = failure.
//! Accepted inputs must satisfy the parser's invariants.
use rout_edge_tcb::fetch::*;
use rout_edge_tcb::fsimg::*;
use rout_edge_tcb::glance::*;
use rout_edge_tcb::routmf03::*;
use rout_edge_tcb::verity::*;
use rout_edge_tcb::witness::*;
use rout_edge_tcb::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(rng: &mut Rng, seed: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(seed);
    let n = 1 + rng.below(8);
    for _ in 0..n {
        if out.is_empty() {
            break;
        }
        match rng.below(6) {
            0 => {
                let i = rng.below(out.len());
                out[i] = rng.next() as u8;
            }
            1 => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            2 => {
                let i = rng.below(out.len());
                out.remove(i);
            }
            3 => {
                let i = rng.below(out.len() + 1);
                out.insert(i, rng.next() as u8);
            }
            4 => {
                let i = rng.below(out.len());
                let v = out[i];
                out[i] = v.wrapping_add(1);
            }
            _ => {
                let i = rng.below(out.len());
                let j = rng.below(out.len());
                out.swap(i, j);
            }
        }
    }
    // Occasionally pure random / truncated.
    match rng.below(16) {
        0 => {
            let len = rng.below(512);
            out.clear();
            for _ in 0..len {
                out.push(rng.next() as u8);
            }
        }
        1 => {
            if !out.is_empty() {
                let cut = rng.below(out.len());
                out.truncate(cut);
            }
        }
        _ => {}
    }
}

fn erofs_seed() -> Vec<u8> {
    let mut img = vec![0u8; 16 * 4096];
    let sb = &mut img[1024..1024 + 128];
    sb[0..4].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
    sb[12] = 12;
    sb[16..24].copy_from_slice(&42u64.to_le_bytes());
    sb[36..40].copy_from_slice(&16u32.to_le_bytes());
    sb[40..44].copy_from_slice(&1u32.to_le_bytes());
    sb[48..64].copy_from_slice(&[7u8; 16]);
    sb[64..68].copy_from_slice(b"rout");
    img
}

fn squashfs_seed() -> Vec<u8> {
    let mut img = vec![0u8; 16 * 4096];
    let b = &mut img[..96];
    b[0..4].copy_from_slice(&0x7371_7368u32.to_le_bytes());
    b[4..8].copy_from_slice(&10u32.to_le_bytes());
    b[12..16].copy_from_slice(&4096u32.to_le_bytes());
    b[20..22].copy_from_slice(&6u16.to_le_bytes());
    b[22..24].copy_from_slice(&12u16.to_le_bytes());
    b[28..30].copy_from_slice(&4u16.to_le_bytes());
    b[40..48].copy_from_slice(&(16u64 * 4096 - 100).to_le_bytes());
    for off in [48usize, 64, 72, 80] {
        b[off..off + 8].copy_from_slice(&200u64.to_le_bytes());
    }
    b[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
    b[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
    img
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let total: u64 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000_000);
    let seed: u64 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x524f_5554_4544_4745);
    let mut rng = Rng(seed | 1);

    let erofs = erofs_seed();
    let squash = squashfs_seed();
    let glance = format!(
        r#"{{"id":"123e4567-e89b-12d3-a456-426614174000","name":"rout-edge-42","status":"active","visibility":"private","protected":true,"disk_format":"raw","container_format":"bare","size":{},"min_ram":2048,"min_disk":8,"properties":{{"rout_sha256":"{}","rout_verity_root":"{}","rout_fs":"erofs","rout_epoch":"7"}}}}"#,
        erofs.len(),
        to_hex(&sha256(&erofs)),
        to_hex(&root_hash(&erofs, b"salt").unwrap()),
    )
    .into_bytes();
    let checkpoint = format!(
        "rout.be/log\n100\n{}\n— rout.be/log {}\n",
        b64_encode(&sha256(b"root")),
        b64_encode(&[1u8; 68]),
    )
    .into_bytes();
    let verity_sb = encode_superblock(&Superblock {
        uuid: [9u8; 16],
        data_blocks: 16,
        salt: b"salt".to_vec(),
    })
    .unwrap()
    .to_vec();
    // ROUTMF03 frame-shaped seed (unsigned keys; parser-level).
    let pq_a = vec![2u8; MLDSA65_PUB_LEN];
    let pq_b = vec![4u8; MLDSA65_PUB_LEN];
    let pq_c = vec![6u8; MLDSA65_PUB_LEN];
    let signers: [(&[u8], &[u8], &[u8]); 3] = [
        (b"root-a", &[1u8; 32], &pq_a),
        (b"root-b", &[3u8; 32], &pq_b),
        (b"root-c", &[5u8; 32], &pq_c),
    ];
    let mut frame = encode_body(
        7,
        42,
        &sha256(b"log"),
        100,
        &sha256(b"v"),
        &sha256(b"i"),
        65536,
        1,
        &signers,
    );
    frame.push(0b011);
    frame.extend(std::iter::repeat(0u8).take(2 * (64 + MLDSA65_SIG_LEN)));
    let url = b"https://images.rout.be/rout/edge-42.img".to_vec();
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();

    let seeds: [&[u8]; 8] = [
        &erofs,
        &squash,
        &glance,
        &checkpoint,
        &verity_sb,
        &frame,
        &url,
        &head,
    ];
    let names = [
        "erofs",
        "squashfs",
        "glance",
        "checkpoint",
        "verity_sb",
        "routmf03",
        "fetch_url",
        "fetch_head",
    ];
    let mut accepted = [0u64; 8];
    let mut refused = [0u64; 8];
    let mut buf: Vec<u8> = Vec::new();
    let start = std::time::Instant::now();
    for i in 0..total {
        let which = (i % 8) as usize;
        mutate(&mut rng, seeds[which], &mut buf);
        let ok = match which {
            0 => match parse_erofs(&buf) {
                Ok(info) => {
                    assert!(info.blocks as u64 <= (buf.len() / 4096) as u64);
                    true
                }
                Err(_) => false,
            },
            1 => match parse_squashfs(&buf) {
                Ok(info) => {
                    assert_eq!(info.compression, 6);
                    assert!(info.bytes_used <= buf.len() as u64);
                    true
                }
                Err(_) => false,
            },
            2 => match parse_glance(&buf) {
                Ok(g) => {
                    assert_eq!(g.size % 4096, 0);
                    assert!(g.epoch >= 1);
                    true
                }
                Err(_) => false,
            },
            3 => match parse_checkpoint(&buf) {
                Ok(cp) => {
                    assert!(cp.tree_size >= 1 && !cp.sig_lines.is_empty());
                    true
                }
                Err(_) => false,
            },
            4 => match parse_superblock(&buf) {
                Ok(sb) => {
                    assert_eq!(encode_superblock(&sb).unwrap().as_slice(), buf.as_slice());
                    true
                }
                Err(_) => false,
            },
            5 => match parse_root_frame(&buf) {
                Ok(f) => {
                    assert!(f.present_count() >= 2);
                    assert!(f.signers[0].kid < f.signers[1].kid);
                    assert!(f.signers[1].kid < f.signers[2].kid);
                    true
                }
                Err(_) => false,
            },
            6 => match core::str::from_utf8(&buf) {
                Ok(s) => match parse_fetch_url(s, &["images.rout.be", "glance.rout.be"]) {
                    Ok(u) => {
                        assert!(u.host == "images.rout.be" || u.host == "glance.rout.be");
                        true
                    }
                    Err(_) => false,
                },
                Err(_) => false,
            },
            _ => match parse_response_head(&buf) {
                Ok(h) => {
                    assert_eq!(h.status, 200);
                    true
                }
                Err(_) => false,
            },
        };
        if ok {
            accepted[which] += 1;
        } else {
            refused[which] += 1;
        }
    }
    let elapsed = start.elapsed();
    let mut total_acc = 0u64;
    for i in 0..8 {
        println!(
            "fuzz {:<12} accepted={} refused={}",
            names[i], accepted[i], refused[i]
        );
        total_acc += accepted[i];
    }
    println!(
        "fuzz total={} accepted={} refused={} seed={:#x} elapsed_ms={} exec_per_sec={}",
        total,
        total_acc,
        total - total_acc,
        seed,
        elapsed.as_millis(),
        (total as f64 / elapsed.as_secs_f64()) as u64
    );
    assert!(total >= 2_000_000 || std::env::var("FUZZ_ALLOW_SMALL").is_ok());
}
