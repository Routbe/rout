use ed25519_dalek::{Signer, SigningKey};
use rout_edge_tcb::activate::{activate, evaluate, ActivateInputs};
use rout_edge_tcb::fetch::*;
use rout_edge_tcb::fsimg::*;
use rout_edge_tcb::glance::*;
use rout_edge_tcb::routmf03::*;
use rout_edge_tcb::verity::*;
use rout_edge_tcb::witness::*;
use rout_edge_tcb::*;

const SALT: &[u8] = b"rout-edge-salt-20261230";

fn erofs_image(blocks: usize) -> Vec<u8> {
    let mut img = vec![0u8; blocks * 4096];
    for (i, b) in img.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let sb = &mut img[1024..1024 + 128];
    for x in sb.iter_mut() {
        *x = 0;
    }
    sb[0..4].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
    sb[12] = 12; // blkszbits
    sb[14..16].copy_from_slice(&1u16.to_le_bytes()); // root_nid
    sb[16..24].copy_from_slice(&42u64.to_le_bytes()); // inos
    sb[36..40].copy_from_slice(&(blocks as u32).to_le_bytes());
    sb[40..44].copy_from_slice(&1u32.to_le_bytes()); // meta_blkaddr
    sb[48..64].copy_from_slice(&[7u8; 16]); // uuid
    sb[64..69].copy_from_slice(b"rout\0");
    img
}

fn squashfs_image(blocks: usize) -> Vec<u8> {
    let mut img = vec![0u8; blocks * 4096];
    let bytes_used = (blocks * 4096 - 100) as u64;
    let b = &mut img[..96];
    b[0..4].copy_from_slice(&0x7371_7368u32.to_le_bytes());
    b[4..8].copy_from_slice(&10u32.to_le_bytes()); // inodes
    b[12..16].copy_from_slice(&4096u32.to_le_bytes());
    b[20..22].copy_from_slice(&6u16.to_le_bytes()); // zstd
    b[22..24].copy_from_slice(&12u16.to_le_bytes()); // block_log
    b[28..30].copy_from_slice(&4u16.to_le_bytes());
    b[40..48].copy_from_slice(&bytes_used.to_le_bytes());
    for off in [48usize, 64, 72, 80] {
        b[off..off + 8].copy_from_slice(&200u64.to_le_bytes());
    }
    b[56..64].copy_from_slice(&u64::MAX.to_le_bytes()); // xattr absent
    b[88..96].copy_from_slice(&u64::MAX.to_le_bytes()); // export absent
    img
}

struct Root {
    kid: &'static [u8],
    ed: SigningKey,
    pq_pub: Vec<u8>,
    pq_priv: fips204::ml_dsa_65::PrivateKey,
}

fn roots() -> Vec<Root> {
    use fips204::traits::{KeyGen, SerDes};
    [("root-a", 1u8), ("root-b", 2), ("root-c", 3)]
        .iter()
        .map(|(kid, seed)| {
            let ed = SigningKey::from_bytes(&[*seed; 32]);
            let (pq_pub, pq_priv) = fips204::ml_dsa_65::KG::keygen_from_seed(&[*seed + 10; 32]);
            Root {
                kid: kid.as_bytes(),
                ed,
                pq_pub: pq_pub.into_bytes().to_vec(),
                pq_priv,
            }
        })
        .collect()
}

fn signed_frame(
    roots: &[Root],
    present: [bool; 3],
    corrupt: Option<usize>,
    image: &[u8],
    log_root: [u8; 32],
) -> Vec<u8> {
    use fips204::traits::Signer as PqSigner;
    let verity_root = root_hash(image, SALT).unwrap();
    let signers: [(&[u8], &[u8], &[u8]); 3] = [
        (
            roots[0].kid,
            &roots[0].ed.verifying_key().to_bytes(),
            &roots[0].pq_pub,
        ),
        (
            roots[1].kid,
            &roots[1].ed.verifying_key().to_bytes(),
            &roots[1].pq_pub,
        ),
        (
            roots[2].kid,
            &roots[2].ed.verifying_key().to_bytes(),
            &roots[2].pq_pub,
        ),
    ];
    // encode_body needs owned ed pubs alive; rebuild with statics via leak-free path:
    let ed_pubs: Vec<[u8; 32]> = roots
        .iter()
        .map(|r| r.ed.verifying_key().to_bytes())
        .collect();
    let signers: [(&[u8], &[u8], &[u8]); 3] = [
        (roots[0].kid, &ed_pubs[0], &roots[0].pq_pub),
        (roots[1].kid, &ed_pubs[1], &roots[1].pq_pub),
        (roots[2].kid, &ed_pubs[2], &roots[2].pq_pub),
    ];
    let body = encode_body(
        7,
        42,
        &log_root,
        100,
        &verity_root,
        &sha256(image),
        image.len() as u64,
        1,
        &signers,
    );
    let mut msg = DOMAIN.to_vec();
    msg.push(0);
    msg.extend_from_slice(&body);
    let mut frame = body.clone();
    let bitmap = present
        .iter()
        .enumerate()
        .fold(0u8, |a, (i, &p)| a | ((p as u8) << i));
    frame.push(bitmap);
    for (i, r) in roots.iter().enumerate() {
        if !present[i] {
            continue;
        }
        let mut ed_sig = r.ed.sign(&msg).to_bytes().to_vec();
        if corrupt == Some(i) {
            ed_sig[0] ^= 1;
        }
        let pq_sig = r
            .pq_priv
            .try_sign_with_seed(&[0x5a; 32], &body, DOMAIN)
            .unwrap();
        frame.extend_from_slice(&ed_sig);
        frame.extend_from_slice(&pq_sig);
    }
    frame
}

fn glance_json(image: &[u8]) -> String {
    format!(
        r#"{{"id":"123e4567-e89b-12d3-a456-426614174000","name":"rout-edge-42","status":"active","visibility":"private","protected":true,"disk_format":"raw","container_format":"bare","size":{},"min_ram":2048,"min_disk":8,"properties":{{"rout_sha256":"{}","rout_verity_root":"{}","rout_fs":"erofs","rout_epoch":"7"}}}}"#,
        image.len(),
        to_hex(&sha256(image)),
        to_hex(&root_hash(image, SALT).unwrap()),
    )
}

fn checkpoint(
    log: &SigningKey,
    witnesses: &[(&str, &SigningKey)],
    root: &[u8; 32],
    ts: u64,
    bad_witness: bool,
) -> Vec<u8> {
    let body = format!("rout.be/log\n100\n{}\n", b64_encode(root));
    let mut out = body.clone();
    let log_pub = log.verifying_key().to_bytes();
    let mut blob = note_key_id("rout.be/log", &log_pub).to_vec();
    blob.extend_from_slice(&log.sign(body.as_bytes()).to_bytes());
    out.push_str(&format!("— rout.be/log {}\n", b64_encode(&blob)));
    for (i, (name, key)) in witnesses.iter().enumerate() {
        let pubkey = key.verifying_key().to_bytes();
        let mut blob = sha256(&pubkey).to_vec();
        blob.extend_from_slice(&ts.to_be_bytes());
        let msg = format!("cosignature/v1\ntime {ts}\n{body}");
        let mut sig = key.sign(msg.as_bytes()).to_bytes().to_vec();
        if bad_witness && i == 0 {
            sig[0] ^= 1;
        }
        blob.extend_from_slice(&sig);
        out.push_str(&format!("— {name} {}\n", b64_encode(&blob)));
    }
    out.into_bytes()
}

#[test]
fn verity_root_and_proof() {
    for blocks in [1usize, 2, 127, 128, 129, 300] {
        let img = erofs_image(blocks);
        let root = root_hash(&img, SALT).unwrap();
        assert_eq!(root, root_hash(&img, SALT).unwrap());
        // Build proof for block 0 and last block from the tree.
        let proof = build_proof(&img, 0);
        verify_block(&img[..4096], 0, blocks as u64, SALT, &proof, &root).unwrap();
        let last = blocks - 1;
        let proof = build_proof(&img, last);
        verify_block(
            &img[last * 4096..],
            last as u64,
            blocks as u64,
            SALT,
            &proof,
            &root,
        )
        .unwrap();
        // Tampered block refuses.
        let mut bad = img[..4096].to_vec();
        bad[10] ^= 1;
        assert!(verify_block(&bad, 0, blocks as u64, SALT, &build_proof(&img, 0), &root).is_err());
    }
    assert_eq!(levels(1), 1);
    assert_eq!(levels(128), 1);
    assert_eq!(levels(129), 2);
    assert_eq!(levels(128 * 128), 2);
    assert_eq!(levels(128 * 128 + 1), 3);
    assert!(root_hash(&[0u8; 100], SALT).is_err());
    assert!(root_hash(&[], SALT).is_err());
}

fn build_proof(image: &[u8], index: usize) -> Vec<[u8; 4096]> {
    let mut cur: Vec<[u8; 32]> = image
        .chunks_exact(4096)
        .map(|b| sha256_2(SALT, b))
        .collect();
    let mut idx = index;
    let mut proof = Vec::new();
    loop {
        let blocks: Vec<[u8; 4096]> = cur
            .chunks(128)
            .map(|c| {
                let mut blk = [0u8; 4096];
                for (i, h) in c.iter().enumerate() {
                    blk[i * 32..i * 32 + 32].copy_from_slice(h);
                }
                blk
            })
            .collect();
        proof.push(blocks[idx / 128]);
        if blocks.len() == 1 {
            break;
        }
        cur = blocks.iter().map(|b| sha256_2(SALT, b)).collect();
        idx /= 128;
    }
    proof
}

#[test]
fn verity_superblock_roundtrip_and_refusals() {
    let sb = Superblock {
        uuid: [9u8; 16],
        data_blocks: 300,
        salt: SALT.to_vec(),
    };
    let enc = encode_superblock(&sb).unwrap();
    assert_eq!(parse_superblock(&enc).unwrap(), sb);
    for off in [0usize, 8, 12, 32, 64, 82, 400] {
        let mut bad = enc;
        bad[off] ^= 1;
        assert!(parse_superblock(&bad).is_err(), "offset {off}");
    }
}

#[test]
fn fs_superblocks() {
    let e = erofs_image(16);
    let info = parse_erofs(&e).unwrap();
    assert_eq!(info.blocks, 16);
    assert!(parse_squashfs(&e).is_err());
    let s = squashfs_image(16);
    assert_eq!(parse_squashfs(&s).unwrap().compression, 6);
    assert!(parse_erofs(&s).is_err());
    // Unknown incompat / device table / wrong compression refuse.
    let mut bad = e.clone();
    bad[1024 + 80] = 0xff;
    bad[1024 + 81] = 0xff;
    assert!(parse_erofs(&bad).is_err());
    let mut bad = e.clone();
    bad[1024 + 80] = 0x10;
    assert!(parse_erofs(&bad).is_err());
    let mut bad = s.clone();
    bad[20] = 1; // gzip
    assert!(parse_squashfs(&bad).is_err());
    let mut bad = s.clone();
    bad[24] = 0xff;
    bad[25] = 0xff;
    assert!(parse_squashfs(&bad).is_err());
}

#[test]
fn glance_pipeline() {
    let img = erofs_image(16);
    let g = parse_glance(glance_json(&img).as_bytes()).unwrap();
    assert_eq!(g.size, img.len() as u64);
    assert_eq!(g.fs, FsType::Erofs);
    for bad in [
        glance_json(&img).replace("\"raw\"", "\"qcow2\""),
        glance_json(&img).replace("\"private\"", "\"public\""),
        glance_json(&img).replace("\"protected\":true", "\"protected\":false"),
        glance_json(&img).replace("\"size\":", "\"checksum\":\"abc\",\"size\":"),
        glance_json(&img).replace("\"erofs\"", "\"ext4\""),
        format!("{} ", glance_json(&img)).replace("} ", "}x"),
        glance_json(&img).replace("\"min_ram\":2048", "\"min_ram\":16384"),
        glance_json(&img).replace("\"rout_epoch\":\"7\"", "\"rout_epoch\":\"07\""),
    ] {
        assert!(parse_glance(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn root_quorum_2_of_3() {
    let img = erofs_image(16);
    let roots = roots();
    let log_root = sha256(b"log-root");
    for present in [
        [true, true, false],
        [true, false, true],
        [false, true, true],
        [true, true, true],
    ] {
        let frame_b = signed_frame(&roots, present, None, &img, log_root);
        let frame = parse_root_frame(&frame_b).unwrap();
        assert_eq!(
            verify_root_quorum(&frame).unwrap(),
            present.iter().filter(|&&p| p).count() as u32
        );
    }
    // 1-of-3 refuses at parse (below threshold).
    let frame_b = signed_frame(&roots, [true, false, false], None, &img, log_root);
    assert!(parse_root_frame(&frame_b).is_err());
    // Present-but-invalid poisons the whole manifest.
    let frame_b = signed_frame(&roots, [true, true, true], Some(2), &img, log_root);
    let frame = parse_root_frame(&frame_b).unwrap();
    assert!(verify_root_quorum(&frame).is_err());
    // Trailing byte refuses.
    let mut frame_b = signed_frame(&roots, [true, true, false], None, &img, log_root);
    frame_b.push(0);
    assert!(parse_root_frame(&frame_b).is_err());
    // Quorum truth table spot checks (Kani proves full space).
    assert!(quorum_accepts(0b011, [true, true, false]));
    assert!(!quorum_accepts(0b011, [true, false, false]));
    assert!(!quorum_accepts(0b001, [true, false, false]));
    assert!(!quorum_accepts(0b1011, [true, true, false]));
}

#[test]
fn witness_quorum_2_of_3() {
    let log = SigningKey::from_bytes(&[21u8; 32]);
    let w: Vec<SigningKey> = [22u8, 23, 24]
        .iter()
        .map(|s| SigningKey::from_bytes(&[*s; 32]))
        .collect();
    let names = [
        "witness-a.rout.be",
        "witness-b.rout.be",
        "witness-c.rout.be",
    ];
    let pinned: [PinnedWitness; 3] = [
        PinnedWitness {
            name: names[0],
            pubkey: w[0].verifying_key().to_bytes(),
        },
        PinnedWitness {
            name: names[1],
            pubkey: w[1].verifying_key().to_bytes(),
        },
        PinnedWitness {
            name: names[2],
            pubkey: w[2].verifying_key().to_bytes(),
        },
    ];
    let root = sha256(b"log-root");
    let now = 1_800_000_000u64;
    let verify = |bytes: &[u8], prev: u64| {
        verify_witness_quorum(
            bytes,
            "rout.be/log",
            "rout.be/log",
            &log.verifying_key().to_bytes(),
            &pinned,
            &root,
            100,
            prev,
            now,
            3600,
            300,
        )
    };
    let two = checkpoint(
        &log,
        &[(names[0], &w[0]), (names[2], &w[2])],
        &root,
        now - 60,
        false,
    );
    assert_eq!(verify(&two, 99).unwrap(), 2);
    let one = checkpoint(&log, &[(names[0], &w[0])], &root, now - 60, false);
    assert!(verify(&one, 99).is_err());
    let bad = checkpoint(
        &log,
        &[(names[0], &w[0]), (names[1], &w[1])],
        &root,
        now - 60,
        true,
    );
    assert!(verify(&bad, 99).is_err());
    let stale = checkpoint(
        &log,
        &[(names[0], &w[0]), (names[1], &w[1])],
        &root,
        now - 7200,
        false,
    );
    assert!(verify(&stale, 99).is_err());
    assert!(verify(&two, 101).is_err()); // rollback
                                         // Unknown signer line refuses.
    let mut unknown = two.clone();
    unknown.extend_from_slice(b"\xe2\x80\x94 evil.example AAAA\n");
    assert!(verify(&unknown, 99).is_err());
}

#[test]
fn activate_gate_all_legs() {
    let img = erofs_image(16);
    let roots = roots();
    let log_root = sha256(b"log-root");
    let frame_b = signed_frame(&roots, [true, true, false], None, &img, log_root);
    let frame = parse_root_frame(&frame_b).unwrap();
    let glance = parse_glance(glance_json(&img).as_bytes()).unwrap();
    let base = ActivateInputs {
        frame: &frame,
        glance: &glance,
        image: &img,
        verity_salt: SALT,
        current_epoch: 6,
        current_generation: 41,
        witness_verified_count: Some(2),
    };
    let d = activate(&base).unwrap();
    assert_eq!(d.legs_passed(), 8);
    // Each single-leg break refuses.
    let no_witness = ActivateInputs {
        witness_verified_count: Some(1),
        ..clone_inputs(&base)
    };
    assert!(!evaluate(&no_witness).accepts());
    let rollback = ActivateInputs {
        current_epoch: 7,
        ..clone_inputs(&base)
    };
    assert!(!evaluate(&rollback).accepts());
    let wrong_salt = ActivateInputs {
        verity_salt: b"wrong",
        ..clone_inputs(&base)
    };
    let d = evaluate(&wrong_salt);
    assert!(!d.verity_root && !d.accepts());
    let mut tampered = img.clone();
    tampered[5000] ^= 1;
    let tampered_inp = ActivateInputs {
        image: &tampered,
        ..clone_inputs(&base)
    };
    let d = evaluate(&tampered_inp);
    assert!(!d.image_hash && !d.verity_root && !d.accepts());
}

fn clone_inputs<'a>(b: &ActivateInputs<'a>) -> ActivateInputs<'a> {
    ActivateInputs {
        frame: b.frame,
        glance: b.glance,
        image: b.image,
        verity_salt: b.verity_salt,
        current_epoch: b.current_epoch,
        current_generation: b.current_generation,
        witness_verified_count: b.witness_verified_count,
    }
}

#[test]
fn fetch_gate() {
    let allow = ["images.rout.be", "glance.rout.be"];
    assert!(parse_fetch_url("https://images.rout.be/rout/edge-42.img", &allow).is_ok());
    assert!(parse_fetch_url("https://images.rout.be:443/rout/edge-42.img", &allow).is_ok());
    for bad in [
        "http://images.rout.be/rout/edge.img",
        "https://evil.example/rout/edge.img",
        "https://images.rout.be.evil.example/rout/edge.img",
        "https://user@images.rout.be/rout/edge.img",
        "https://images.rout.be/rout/../edge.img",
        "https://images.rout.be/rout/edge.img?x=1",
        "https://images.rout.be/rout/edge.img#frag",
        "https://images.rout.be/%2e%2e/edge.img",
        "https://images.rout.be:8443/rout/edge.img",
        "https://IMAGES.rout.be/rout/edge.img",
        "//images.rout.be/rout/edge.img",
        "https://images.rout.be./rout/edge.img",
    ] {
        assert!(parse_fetch_url(bad, &allow).is_err(), "{bad}");
        assert!(parse_redirect(bad, &allow).is_err(), "{bad}");
    }
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nContent-Type: application/octet-stream\r\n\r\n";
    assert_eq!(parse_response_head(head).unwrap().content_length, 65536);
    for bad in [
        &b"HTTP/1.1 302 Found\r\nContent-Length: 1\r\nContent-Type: application/octet-stream\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\nContent-Type: application/octet-stream\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/html\r\n\r\n",
    ] {
        assert!(parse_response_head(bad).is_err());
    }
}

#[test]
fn zeroize_and_b64() {
    let mut buf = [0xabu8; 64];
    zeroize_buf::wipe(&mut buf);
    assert!(buf.iter().all(|&x| x == 0));
    let mut secret = zeroize_buf::SecretBuf::new([7u8; 32]);
    secret.wipe_now();
    assert!(secret.expose().iter().all(|&x| x == 0));
    assert_eq!(b64_decode(b"aGVsbG8=", 16).unwrap(), b"hello");
    assert_eq!(b64_encode(b"hello"), "aGVsbG8=");
    assert!(b64_decode(b"aGVsbG8", 16).is_none()); // unpadded
    assert!(b64_decode(b"aGVsbG9=", 16).is_none()); // non-canonical pad bits? '9' vs '8'
    assert!(hex32(&[b'A'; 64]).is_none()); // uppercase refuses
}
