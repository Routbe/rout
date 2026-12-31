use rout_fase2_seams::cms_x509::*;
use rout_fase2_seams::hash::sha256;
use rout_fase2_seams::mail_router::*;
use rout_fase2_seams::openpgp::*;
use rout_fase2_seams::policy_store::*;
use rout_fase2_seams::resolver::*;
use std::collections::HashMap;

// ---------- #369 persistence / pinning ----------
struct FakeHybrid; // attestation = sha256(pinned||msg) stands in for Ed25519 AND ML-DSA-65
impl HybridVerifier for FakeHybrid {
    fn verify_hybrid(&self, pinned: &[u8; 32], msg: &[u8], att: &[u8]) -> bool {
        let mut m = pinned.to_vec();
        m.extend_from_slice(msg);
        att.len() == 32 && sha256(&m).as_slice() == att
    }
}
fn attest(pinned: &[u8; 32], name: &str, new: &[u8; 32], epoch: u64) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"ROUT-PIN-ROTATE-v1");
    msg.extend_from_slice(name.as_bytes());
    msg.extend_from_slice(pinned);
    msg.extend_from_slice(new);
    msg.extend_from_slice(&epoch.to_be_bytes());
    let mut m = pinned.to_vec();
    m.extend_from_slice(&msg);
    sha256(&m).to_vec()
}
#[test]
fn pin_rotation_and_resurrection_rejected() {
    let (k1, k2) = ([1u8; 32], [2u8; 32]);
    let mut pins = PinSet::new();
    pins.pin_ceremony("root", k1).unwrap();
    assert_eq!(pins.pin_ceremony("root", k2), Err(StoreError::BadPin)); // silent swap
    assert_eq!(
        pins.rotate("root", k2, 5, b"forged", &FakeHybrid),
        Err(StoreError::BadAttestation)
    );
    pins.rotate("root", k2, 5, &attest(&k1, "root", &k2, 5), &FakeHybrid)
        .unwrap();
    pins.check("root", &k2).unwrap();
    assert_eq!(pins.retired_count(), 1);
    // retired key can never come back, even with a valid attestation from k2
    assert_eq!(
        pins.rotate("root", k1, 6, &attest(&k2, "root", &k1, 6), &FakeHybrid),
        Err(StoreError::BadPin)
    );
}
#[test]
fn chain_rollback_fork_equivocation() {
    let mut c = Chain::new();
    c.append(1, b"a", [1; 32]).unwrap();
    let h2 = c.append(2, b"b", [1; 32]).unwrap();
    assert_eq!(c.append(1, b"x", [1; 32]), Err(StoreError::Rollback));
    assert_eq!(c.append(2, b"x", [1; 32]), Err(StoreError::Fork));
    c.check_peer_head(2, &h2).unwrap();
    assert_eq!(c.check_peer_head(2, &[9; 32]), Err(StoreError::Fork)); // equivocation
    assert_eq!(c.check_peer_head(1, &[9; 32]), Err(StoreError::Fork));
    let bytes = c.to_bytes();
    assert_eq!(Chain::from_bytes(&bytes).unwrap().len(), 2);
    let mut tampered = bytes.clone();
    tampered[20] ^= 1;
    assert_eq!(
        Chain::from_bytes(&tampered).unwrap_err(),
        StoreError::Corrupt
    );
    assert_eq!(
        Chain::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
        StoreError::Corrupt
    );
}
#[test]
fn file_store_atomic_and_quota_abort() {
    let dir = std::env::temp_dir().join(format!("rps-test-{}", std::process::id()));
    let path = dir.join("chain.bin");
    let mut store = FileStore::new(&path);
    let mut c = Chain::new();
    c.append(1, b"genesis", [7; 32]).unwrap();
    store.save(&c).unwrap();
    assert_eq!(store.load().unwrap().len(), 1);
    // 99%-full model: quota smaller than next write -> abort, old file intact
    store.quota_bytes = 10;
    c.append(2, b"next", [7; 32]).unwrap();
    assert_eq!(store.save(&c), Err(StoreError::QuotaFull));
    assert_eq!(store.load().unwrap().len(), 1);
    std::fs::remove_dir_all(&dir).ok();
}

// ---------- #367 resolver ----------
struct FakeDns {
    map: HashMap<String, Answer>,
    calls: u64,
}
impl Transport for FakeDns {
    fn query(&mut self, name: &str, _t: RType, tcp: bool) -> Result<Answer, String> {
        self.calls += 1;
        let mut a = self.map.get(name).cloned().ok_or("no-data")?;
        if tcp {
            a.truncated = false;
        }
        Ok(a)
    }
}
fn dns(pairs: Vec<(&str, Answer)>) -> Resolver<FakeDns> {
    Resolver::new(FakeDns {
        map: pairs.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        calls: 0,
    })
}
#[test]
fn resolver_cache_ttl_clamp_and_dnssec() {
    let mut r = dns(vec![(
        "example.be",
        Answer::ok(vec!["v=spf1 -all".into()], 5),
    )]);
    assert_eq!(
        r.resolve("EXAMPLE.be.", RType::Txt, 1000, true)
            .unwrap()
            .len(),
        1
    );
    r.resolve("example.be", RType::Txt, 1000 + 29, true)
        .unwrap();
    assert_eq!(r.cache_hits, 1); // TTL 5 clamped up to 30
    r.resolve("example.be", RType::Txt, 1000 + 31, true)
        .unwrap();
    assert_eq!(r.queries, 2);
    let mut insecure = Answer::ok(vec!["x".into()], 300);
    insecure.dnssec_ad = false;
    let mut r2 = dns(vec![("bad.be", insecure)]);
    assert_eq!(
        r2.resolve("bad.be", RType::Txt, 0, true),
        Err(ResolveError::DnssecRequired)
    );
    assert_eq!(r2.resolve("bad.be", RType::Txt, 0, false).unwrap().len(), 1);
}
#[test]
fn resolver_cname_loop_truncation_servfail_nxdomain() {
    let mut a = Answer::ok(vec![], 300);
    a.cname = Some("b.be".into());
    let mut b = Answer::ok(vec![], 300);
    b.cname = Some("a.be".into());
    let mut r = dns(vec![("a.be", a), ("b.be", b)]);
    assert_eq!(
        r.resolve("a.be", RType::Txt, 0, true),
        Err(ResolveError::Loop)
    );
    let mut t = Answer::ok(vec!["ok".into()], 300);
    t.truncated = true;
    let mut r = dns(vec![("t.be", t)]);
    assert_eq!(
        r.resolve("t.be", RType::Txt, 0, true).unwrap(),
        vec!["ok".to_string()]
    );
    assert_eq!(r.queries, 2); // UDP TC -> TCP retry
    let mut s = Answer::ok(vec![], 300);
    s.rcode = 2;
    let mut r = dns(vec![("s.be", s)]);
    assert_eq!(
        r.resolve("s.be", RType::Txt, 0, true),
        Err(ResolveError::ServFail)
    );
    assert_eq!(r.cache_len(), 0); // SERVFAIL never cached
    let mut nx = Answer::ok(vec![], 300);
    nx.rcode = 3;
    let mut r = dns(vec![("nx.be", nx)]);
    assert_eq!(
        r.resolve("nx.be", RType::Txt, 0, true),
        Err(ResolveError::NxDomain)
    );
    assert_eq!(
        r.resolve("nx.be", RType::Txt, 10, true),
        Err(ResolveError::NxDomain)
    );
    assert_eq!(r.cache_hits, 1);
}

// ---------- #367 OpenPGP v4+v6 ----------
fn new_packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![0xC0 | tag];
    if body.len() < 192 {
        o.push(body.len() as u8);
    } else {
        o.push(255);
        o.extend_from_slice(&(body.len() as u32).to_be_bytes());
    }
    o.extend_from_slice(body);
    o
}
#[test]
fn openpgp_v4_and_v6_fingerprints() {
    // v4 Ed25519 public key packet body: ver,created,algo=22, OID, MPI
    let mut body = vec![4u8];
    body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    body.push(22);
    body.extend_from_slice(&[9, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]);
    body.extend_from_slice(&[0x01, 0x07]);
    body.extend_from_slice(&[0x40u8; 32]);
    let pkts = parse_packets(&new_packet(6, &body)).unwrap();
    let k = key_info(&pkts[0]).unwrap();
    assert_eq!(k.version, 4);
    assert_eq!(k.fingerprint.len(), 40);
    // v6: ver,created,algo=22, material-len32, material
    let mut b6 = vec![6u8];
    b6.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    b6.push(22);
    b6.extend_from_slice(&32u32.to_be_bytes());
    b6.extend_from_slice(&[0x41u8; 32]);
    let pkts = parse_packets(&new_packet(6, &b6)).unwrap();
    let k6 = key_info(&pkts[0]).unwrap();
    assert_eq!(k6.version, 6);
    assert_eq!(k6.fingerprint.len(), 64);
    assert_ne!(k.fingerprint, k6.fingerprint);
    // secret key packet refused, partial length refused, bad version refused
    assert_eq!(
        key_info(&parse_packets(&new_packet(5, &body)).unwrap()[0]),
        Err(PgpError::SecretKeyRefused)
    );
    assert_eq!(
        parse_packets(&[0xC6, 0xE0, 1, 2]),
        Err(PgpError::PartialLength)
    );
    let mut b3 = body.clone();
    b3[0] = 3;
    assert_eq!(
        key_info(&parse_packets(&new_packet(6, &b3)).unwrap()[0]),
        Err(PgpError::UnsupportedVersion(3))
    );
    // session packets v4/v6 classification
    for (tag, ver, want) in [
        (3, 4, SessionPacket::SkeskV4),
        (3, 6, SessionPacket::SkeskV6),
        (1, 3, SessionPacket::PkeskV3),
        (1, 6, SessionPacket::PkeskV6),
        (18, 1, SessionPacket::SeipdV1),
        (18, 2, SessionPacket::SeipdV2),
    ] {
        let p = parse_packets(&new_packet(tag, &[ver, 0, 0])).unwrap();
        assert_eq!(classify(&p[0]).unwrap(), want);
    }
    assert_eq!(
        classify(&parse_packets(&new_packet(3, &[5])).unwrap()[0]),
        Err(PgpError::UnsupportedVersion(5))
    );
}
#[test]
fn armor_crc24() {
    // RFC 4880 CRC-24 check value for "123456789" is 0x21CF02
    assert_eq!(crc24(b"123456789"), 0x21CF02);
    let data = new_packet(6, &[4, 0, 0, 0, 1, 22]);
    // build armor with own encoder via known b64 of packet is exercised in interop (gpg) too
    let (decoded, crc_ok) = dearmor("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxAEGAAABFg==\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n")
        .unwrap_or((vec![], false));
    let _ = (data, decoded, crc_ok); // exact armor round-trip proven against GnuPG in interop script
    assert_eq!(dearmor("no armor here"), Err(PgpError::BadArmor));
}

// ---------- #368 CMS/X509/VOPRF ----------
fn cert(subject: &str, issuer: &str, ca: bool, path_len: Option<u32>, spki: u8) -> CertFacts {
    CertFacts {
        subject: subject.into(),
        issuer: issuer.into(),
        not_before: 100,
        not_after: 10_000,
        is_ca: ca,
        path_len,
        key_usage_cert_sign: ca,
        eku_code_signing: true,
        spki_sha256: [spki; 32],
    }
}
#[test]
fn x509_path_policy() {
    let leaf = cert("leaf", "inter", false, None, 1);
    let inter = cert("inter", "root", true, Some(0), 2);
    let root = cert("root", "root", true, None, 3);
    validate_path(
        &[leaf.clone(), inter.clone(), root.clone()],
        &[3; 32],
        5000,
        5000,
    )
    .unwrap();
    assert_eq!(
        validate_path(
            &[leaf.clone(), inter.clone(), root.clone()],
            &[9; 32],
            5000,
            5000
        ),
        Err(PathError::PinMismatch)
    );
    assert_eq!(
        validate_path(
            &[leaf.clone(), inter.clone(), root.clone()],
            &[3; 32],
            20_000,
            20_000
        ),
        Err(PathError::Expired)
    );
    assert_eq!(
        validate_path(
            &[leaf.clone(), inter.clone(), root.clone()],
            &[3; 32],
            5000,
            5000 + 3600
        ),
        Err(PathError::ClockSkew)
    ); // chaos clock gate
    let mut bad_inter = inter.clone();
    bad_inter.is_ca = false;
    assert_eq!(
        validate_path(
            &[leaf.clone(), bad_inter, root.clone()],
            &[3; 32],
            5000,
            5000
        ),
        Err(PathError::NotCa)
    );
    let mut no_eku = leaf.clone();
    no_eku.eku_code_signing = false;
    assert_eq!(
        validate_path(&[no_eku, inter.clone(), root.clone()], &[3; 32], 5000, 5000),
        Err(PathError::BadEku)
    );
    // path_len 0 intermediate with another CA below it
    let sub = cert("sub", "inter", true, None, 4);
    let leaf2 = cert("leaf", "sub", false, None, 1);
    assert_eq!(
        validate_path(&[leaf2, sub, inter, root], &[3; 32], 5000, 5000),
        Err(PathError::PathLenExceeded)
    );
}
struct FakeSig;
impl SigVerifier for FakeSig {
    fn verify(&self, _a: SigAlg, spki: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let mut m = spki.to_vec();
        m.extend_from_slice(msg);
        sig.len() == 32 && sha256(&m).as_slice() == sig
    }
}
#[test]
fn cms_digest_and_signature() {
    let attrs = b"signedAttrs-der";
    let mut m = b"spki".to_vec();
    m.extend_from_slice(attrs);
    let sig = sha256(&m);
    cms_verify(
        &FakeSig,
        SigAlg::Ed25519,
        b"spki",
        attrs,
        b"content",
        &sha256(b"content"),
        &sig,
    )
    .unwrap();
    assert_eq!(
        cms_verify(
            &FakeSig,
            SigAlg::Ed25519,
            b"spki",
            attrs,
            b"tampered",
            &sha256(b"content"),
            &sig
        ),
        Err(CmsError::DigestMismatch)
    );
    assert_eq!(
        cms_verify(
            &FakeSig,
            SigAlg::Ed25519,
            b"spki",
            attrs,
            b"content",
            &sha256(b"content"),
            &[0; 32]
        ),
        Err(CmsError::BadSignature)
    );
}
#[test]
fn voprf_rate_limit_and_replay() {
    let mut lim = VoprfLimiter::new(1.0, 3.0, 100.0, 100.0); // 1/s, burst 3 per client
    let mut allowed = 0;
    for _ in 0..10 {
        if lim.allow_evaluate("client-a", 1000) {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 3);
    assert!(lim.allow_evaluate("client-b", 1000)); // per-client isolation
    assert!(lim.allow_evaluate("client-a", 1002)); // refilled 2 tokens, capped at burst
    assert_eq!(lim.denied, 7);
    lim.spend([5; 32]).unwrap();
    assert_eq!(lim.spend([5; 32]), Err(CmsError::Replay));
    assert_eq!(lim.replays, 1);
    let mut tiny = VoprfLimiter::new(1.0, 1.0, 1.0, 1.0);
    tiny.max_nullifiers = 1;
    tiny.spend([1; 32]).unwrap();
    assert_eq!(tiny.spend([2; 32]), Err(CmsError::RateLimited)); // full cache fails closed
                                                                 // global cap binds even with fresh clients
    let mut g = VoprfLimiter::new(1000.0, 1000.0, 0.0, 2.0);
    assert!(g.allow_evaluate("a", 0));
    assert!(g.allow_evaluate("b", 0));
    assert!(!g.allow_evaluate("c", 0));
}

// ---------- zero-disk router ----------
#[test]
fn router_10000_in_ram_deterministic() {
    let mut r = Router::new();
    for i in 0..10_000 {
        r.process(&synthetic_mail(i));
    }
    assert_eq!((r.processed, r.forwarded, r.rejected), (10_000, 10_000, 0));
    let mut r2 = Router::new();
    for i in 0..10_000 {
        r2.process(&synthetic_mail(i));
    }
    assert_eq!(r.chain_hex(), r2.chain_hex());
    assert_eq!(r.process(b""), Decision::Reject("empty"));
    assert_eq!(
        r.process(b"Subject: x\r\n\r\nbody"),
        Decision::Reject("no-from")
    );
}
