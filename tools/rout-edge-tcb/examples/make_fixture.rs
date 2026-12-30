//! Deterministic TEST fixture generator for the pipeline
//! validation script: synthetic erofs image, Glance record,
//! ROUTMF03 2-of-3 signed root frame, C2SP checkpoint with
//! 2-of-3 witness cosignatures, verity superblock. TEST keys
//! only (fixed seeds); never production material.
//! Usage: make_fixture <outdir>
use ed25519_dalek::{Signer, SigningKey};
use rout_edge_tcb::routmf03::*;
use rout_edge_tcb::verity::*;
use rout_edge_tcb::witness::*;
use rout_edge_tcb::*;

fn main() {
    let outdir = std::env::args().nth(1).expect("outdir");
    std::fs::create_dir_all(&outdir).unwrap();
    let salt: &[u8] = b"rout-edge-salt-20261230";
    // Synthetic erofs image, 16 blocks.
    let mut img = vec![0u8; 16 * 4096];
    for (i, b) in img.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    {
        let sb = &mut img[1024..1024 + 128];
        for x in sb.iter_mut() {
            *x = 0;
        }
        sb[0..4].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
        sb[12] = 12;
        sb[14..16].copy_from_slice(&1u16.to_le_bytes());
        sb[16..24].copy_from_slice(&42u64.to_le_bytes());
        sb[36..40].copy_from_slice(&16u32.to_le_bytes());
        sb[40..44].copy_from_slice(&1u32.to_le_bytes());
        sb[48..64].copy_from_slice(&[7u8; 16]);
        sb[64..68].copy_from_slice(b"rout");
    }
    let verity_root = root_hash(&img, salt).unwrap();
    let image_sha = sha256(&img);
    let log_root = sha256(b"log-root");

    // 2-of-3 hybrid root frame (root-a + root-b present).
    use fips204::traits::{KeyGen, SerDes, Signer as PqSigner};
    let kids: [&[u8]; 3] = [b"root-a", b"root-b", b"root-c"];
    let mut ed_keys = Vec::new();
    let mut pq_pubs = Vec::new();
    let mut pq_privs = Vec::new();
    for seed in [1u8, 2, 3] {
        ed_keys.push(SigningKey::from_bytes(&[seed; 32]));
        let (pq_pub, pq_priv) = fips204::ml_dsa_65::KG::keygen_from_seed(&[seed + 10; 32]);
        pq_pubs.push(pq_pub.into_bytes().to_vec());
        pq_privs.push(pq_priv);
    }
    let ed_pubs: Vec<[u8; 32]> = ed_keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect();
    let signers: [(&[u8], &[u8], &[u8]); 3] = [
        (kids[0], &ed_pubs[0], &pq_pubs[0]),
        (kids[1], &ed_pubs[1], &pq_pubs[1]),
        (kids[2], &ed_pubs[2], &pq_pubs[2]),
    ];
    let body = encode_body(
        7,
        42,
        &log_root,
        100,
        &verity_root,
        &image_sha,
        img.len() as u64,
        1,
        &signers,
    );
    let mut msg = DOMAIN.to_vec();
    msg.push(0);
    msg.extend_from_slice(&body);
    let mut frame = body.clone();
    frame.push(0b011);
    for i in 0..2 {
        frame.extend_from_slice(&ed_keys[i].sign(&msg).to_bytes());
        frame.extend_from_slice(
            &pq_privs[i]
                .try_sign_with_seed(&[0x5a; 32], &body, DOMAIN)
                .unwrap(),
        );
    }

    // Checkpoint + 2-of-3 witnesses at fixed time.
    let now: u64 = 1_800_000_000;
    let log = SigningKey::from_bytes(&[21u8; 32]);
    let wnames = [
        "witness-a.rout.be",
        "witness-b.rout.be",
        "witness-c.rout.be",
    ];
    let wkeys: Vec<SigningKey> = [22u8, 23, 24]
        .iter()
        .map(|s| SigningKey::from_bytes(&[*s; 32]))
        .collect();
    let cp_body = format!("rout.be/log\n100\n{}\n", b64_encode(&log_root));
    let mut cp = cp_body.clone();
    let mut blob = note_key_id("rout.be/log", &log.verifying_key().to_bytes()).to_vec();
    blob.extend_from_slice(&log.sign(cp_body.as_bytes()).to_bytes());
    cp.push_str(&format!("— rout.be/log {}\n", b64_encode(&blob)));
    for i in [0usize, 2] {
        let pubkey = wkeys[i].verifying_key().to_bytes();
        let mut blob = sha256(&pubkey).to_vec();
        blob.extend_from_slice(&(now - 60).to_be_bytes());
        let m = format!("cosignature/v1\ntime {}\n{cp_body}", now - 60);
        blob.extend_from_slice(&wkeys[i].sign(m.as_bytes()).to_bytes());
        cp.push_str(&format!("— {} {}\n", wnames[i], b64_encode(&blob)));
    }
    // Verify witness quorum here so the fixture is self-proving;
    // the pipeline script passes the count to rout-edge-activate.
    let pinned: [PinnedWitness; 3] = [
        PinnedWitness {
            name: wnames[0],
            pubkey: wkeys[0].verifying_key().to_bytes(),
        },
        PinnedWitness {
            name: wnames[1],
            pubkey: wkeys[1].verifying_key().to_bytes(),
        },
        PinnedWitness {
            name: wnames[2],
            pubkey: wkeys[2].verifying_key().to_bytes(),
        },
    ];
    let wcount = verify_witness_quorum(
        cp.as_bytes(),
        "rout.be/log",
        "rout.be/log",
        &log.verifying_key().to_bytes(),
        &pinned,
        &log_root,
        100,
        99,
        now,
        3600,
        300,
    )
    .expect("fixture witness quorum");
    assert_eq!(wcount, 2);

    let glance = format!(
        r#"{{"id":"123e4567-e89b-12d3-a456-426614174000","name":"rout-edge-42","status":"active","visibility":"private","protected":true,"disk_format":"raw","container_format":"bare","size":{},"min_ram":2048,"min_disk":8,"properties":{{"rout_sha256":"{}","rout_verity_root":"{}","rout_fs":"erofs","rout_epoch":"7"}}}}"#,
        img.len(),
        to_hex(&image_sha),
        to_hex(&verity_root),
    );
    let sb = encode_superblock(&Superblock {
        uuid: [9u8; 16],
        data_blocks: 16,
        salt: salt.to_vec(),
    })
    .unwrap();

    std::fs::write(format!("{outdir}/image.erofs"), &img).unwrap();
    std::fs::write(format!("{outdir}/glance.json"), glance).unwrap();
    std::fs::write(format!("{outdir}/frame.bin"), &frame).unwrap();
    std::fs::write(format!("{outdir}/checkpoint.txt"), &cp).unwrap();
    std::fs::write(format!("{outdir}/verity.sb"), sb).unwrap();
    println!("fixture image_sha256={}", to_hex(&image_sha));
    println!("fixture verity_root={}", to_hex(&verity_root));
    println!("fixture salt_hex={}", to_hex(salt));
    println!("fixture witness_verified={wcount}");
    println!("fixture frame_bytes={}", frame.len());
}
