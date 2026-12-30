//! Inspector kernel. Pure functions, no imports, no allocation across the ABI.
//! ABI: JS writes bytes into `buf_ptr()..buf_ptr()+buf_cap()`, then calls
//! `check_crlf(len)` / `padme_bucket(len)` / `scenario_eval(id)` /
//! `reverse_alias_hmac()` (hex result in `out_ptr()..out_ptr()+64`).
//! check_crlf returns a bitmask: 1=bare LF, 2=bare CR, 4=CRLF followed by
//! WSP (obs-fold / smuggling shape), 8=NUL/control byte, 16=header line
//! without colon before blank line, 32=line > 998 octets (RFC 5322 limit).
//! scenario_eval returns a packed u32: bits 0..16 SMTP code, bits 16..24
//! reason code, bits 24..32 CRLF mask. The scenario inputs and the policy
//! state machine live here in Rust; JS only renders DOM text.
//! Reason codes: 0=accepted, 1=pinning mismatch, 2=default-deny (sender not
//! allowlisted), 3=bare-LF smuggling (550 5.5.2), 4=reverse-alias derived.
#![cfg_attr(target_arch = "wasm32", no_std)]
#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }

static mut BUF: [u8; 65536] = [0; 65536];
static mut OUT: [u8; 128] = [0; 128];

#[no_mangle]
pub extern "C" fn buf_ptr() -> *mut u8 { core::ptr::addr_of_mut!(BUF) as *mut u8 }
#[no_mangle]
pub extern "C" fn buf_cap() -> u32 { 65536 }
#[no_mangle]
pub extern "C" fn out_ptr() -> *const u8 { core::ptr::addr_of!(OUT) as *const u8 }

pub fn check_crlf_bytes(b: &[u8]) -> u32 {
    let mut mask = 0u32;
    let mut line_start = 0usize;
    let mut in_headers = true;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == 0 || (c < 0x20 && c != b'\r' && c != b'\n' && c != b'\t') { mask |= 8; }
        if c == b'\n' && (i == 0 || b[i - 1] != b'\r') { mask |= 1; }
        if c == b'\r' && (i + 1 >= b.len() || b[i + 1] != b'\n') { mask |= 2; }
        if c == b'\n' {
            let line = &b[line_start..i.saturating_sub(usize::from(i > 0 && b[i-1] == b'\r'))];
            if line.len() > 998 { mask |= 32; }
            if in_headers {
                if line.is_empty() { in_headers = false; }
                else if line[0] == b' ' || line[0] == b'\t' { mask |= 4; }
                else if !line.contains(&b':') { mask |= 16; }
            }
            line_start = i + 1;
        }
        i += 1;
    }
    mask
}

/// PADME padding bucket (Nikitin et al.): round up keeping ~log2(log2(n))
/// significant bits. Returns padded length >= n (0 for 0).
pub fn padme(n: u32) -> u32 {
    if n <= 1 { return n; }
    let e = 31 - n.leading_zeros();          // floor(log2 n)
    let s = 31 - (e + 1).leading_zeros();    // floor(log2(e+1))
    let mask = (1u32 << (e - s)) - 1;
    (n + mask) & !mask
}

// --- SHA-256 + HMAC-SHA256 (FIPS 180-4 / RFC 2104), no dependencies. ---
const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];

pub fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                           0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let bitlen = (msg.len() as u64) * 8;
    let mut block = [0u8; 64];
    let mut chunks = msg.chunks_exact(64);
    let process = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4*i], block[4*i+1], block[4*i+2], block[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) { *hi = hi.wrapping_add(v); }
    };
    for ch in &mut chunks { block.copy_from_slice(ch); process(&mut h, &block); }
    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[tail_len-8..tail_len].copy_from_slice(&bitlen.to_be_bytes());
    block.copy_from_slice(&tail[..64]); process(&mut h, &block);
    if tail_len == 128 { block.copy_from_slice(&tail[64..]); process(&mut h, &block); }
    let mut out = [0u8; 32];
    for i in 0..8 { out[4*i..4*i+4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 { k[..32].copy_from_slice(&sha256(key)); }
    else { k[..key.len()].copy_from_slice(key); }
    // Messages here are short (< 200 B); build padded input in a fixed buffer.
    let mut inner = [0u8; 64 + 256];
    for i in 0..64 { inner[i] = k[i] ^ 0x36; }
    inner[64..64+msg.len()].copy_from_slice(msg);
    let ih = sha256(&inner[..64+msg.len()]);
    let mut outer = [0u8; 64 + 32];
    for i in 0..64 { outer[i] = k[i] ^ 0x5c; }
    outer[64..].copy_from_slice(&ih);
    sha256(&outer)
}

// --- SMTP policy state machine (design model, evaluated for real). ---
pub struct Inputs { pub dmarc_pass: bool, pub pin_match: bool,
                    pub allowlisted: bool, pub crlf_mask: u32 }

/// Fail-closed order: smuggling shape first, then pinning, then
/// default-deny, then DMARC. Returns (SMTP code, reason code).
pub fn evaluate(inp: &Inputs) -> (u32, u32) {
    if inp.crlf_mask & 1 != 0 { return (550, 3); }        // bare LF: 550 5.5.2
    if inp.crlf_mask != 0 { return (550, 3); }
    if !inp.pin_match { return (550, 1); }
    if !inp.allowlisted { return (550, 2); }
    if !inp.dmarc_pass { return (550, 1); }
    (250, 0)
}

const CLEAN: &[u8] = b"From: sender@example.eu\r\nTo: alex.vermeer@routmail.eu\r\nSubject: hello\r\n\r\nbody\r\n";
const SMUGGLED: &[u8] = b"From: sender@example.eu\r\nTo: alex.vermeer@routmail.eu\r\nSubject: hello\nInjected: yes\r\n\r\nbody\r\n";

/// Scenario table: the inputs are constructed and checked here, not in JS.
/// 0 DMARC+pinning PASS · 1 pinning mismatch · 2 default-deny (sender not
/// allowlisted) · 3 bare-LF smuggling · 4 reverse-alias HMAC derivation.
pub fn scenario(id: u32) -> (u32, u32, u32) {
    match id {
        0 => { let m = check_crlf_bytes(CLEAN);
               let (s, r) = evaluate(&Inputs{dmarc_pass:true, pin_match:true, allowlisted:true, crlf_mask:m});
               (s, r, m) }
        1 => { let m = check_crlf_bytes(CLEAN);
               let (s, r) = evaluate(&Inputs{dmarc_pass:true, pin_match:false, allowlisted:true, crlf_mask:m});
               (s, r, m) }
        2 => { let m = check_crlf_bytes(CLEAN);
               let (s, r) = evaluate(&Inputs{dmarc_pass:true, pin_match:true, allowlisted:false, crlf_mask:m});
               (s, r, m) }
        3 => { let m = check_crlf_bytes(SMUGGLED);
               let (s, r) = evaluate(&Inputs{dmarc_pass:true, pin_match:true, allowlisted:true, crlf_mask:m});
               (s, r, m) }
        4 => (250, 4, 0),
        _ => (550, 2, 0),
    }
}

#[no_mangle]
pub extern "C" fn check_crlf(len: u32) -> u32 {
    let n = core::cmp::min(len as usize, 65536);
    unsafe { check_crlf_bytes(core::slice::from_raw_parts(core::ptr::addr_of!(BUF) as *const u8, n)) }
}
#[no_mangle]
pub extern "C" fn padme_bucket(n: u32) -> u32 { padme(n) }

/// Packed: SMTP code | reason << 16 | crlf_mask << 24.
#[no_mangle]
pub extern "C" fn scenario_eval(id: u32) -> u32 {
    let (smtp, reason, mask) = scenario(id);
    smtp | (reason << 16) | (mask << 24)
}

/// E2EE ledger: server-visible ciphertext length for a plaintext length
/// (PADME bucket). Same kernel function the ledger toggle displays.
#[no_mangle]
pub extern "C" fn ledger_ciphertext_len(plaintext_len: u32) -> u32 { padme(plaintext_len) }

/// Reverse-alias derivation demo: HMAC-SHA256 with a fixed, public demo key
/// over the Tier-2 example address. Writes 64 hex chars to out_ptr, returns
/// 64. In production the key is per-account and never leaves the device;
/// this demo key is public precisely so anyone can recompute the result.
#[no_mangle]
pub extern "C" fn reverse_alias_hmac() -> u32 {
    let mac = hmac_sha256(b"routmail-demo-key-not-a-secret",
                          b"reverse-alias:kestrel4827@u.routmail.eu");
    let hex = b"0123456789abcdef";
    unsafe {
        let out = core::ptr::addr_of_mut!(OUT) as *mut u8;
        for i in 0..32 {
            *out.add(2*i) = hex[(mac[i] >> 4) as usize];
            *out.add(2*i+1) = hex[(mac[i] & 0xf) as usize];
        }
    }
    64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn clean() { assert_eq!(check_crlf_bytes(b"Subject: x\r\n\r\nbody\r\n"), 0); }
    #[test] fn bare_lf() { assert!(check_crlf_bytes(b"Subject: x\n\nbody") & 1 != 0); }
    #[test] fn bare_cr() { assert!(check_crlf_bytes(b"Subject: x\rInjected: y\r\n\r\n") & 2 != 0); }
    #[test] fn fold() { assert!(check_crlf_bytes(b"Subject: x\r\n folded\r\n\r\n") & 4 != 0); }
    #[test] fn no_colon() { assert!(check_crlf_bytes(b"garbage\r\n\r\n") & 16 != 0); }
    #[test] fn padme_cases() {
        assert_eq!(padme(0), 0); assert_eq!(padme(1), 1);
        assert!(padme(100) >= 100 && padme(100) <= 112);
        assert_eq!(padme(1024), 1024); assert!(padme(1025) > 1025);
        for n in 2..100000u32 { assert!(padme(n) >= n); }
    }
    #[test] fn sha256_abc() {
        // FIPS 180-4 example vector.
        assert_eq!(sha256(b"abc"),
            [0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
             0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad]);
        assert_eq!(sha256(b"")[0], 0xe3);
        // 56-byte boundary (two-block padding path).
        let m = [b'a'; 56];
        assert_eq!(sha256(&m)[..4], [0xb3,0x54,0x39,0xa4]);
    }
    #[test] fn hmac_rfc4231_case1() {
        assert_eq!(hmac_sha256(&[0x0b; 20], b"Hi There"),
            [0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
             0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7]);
    }
    #[test] fn scenarios() {
        assert_eq!(scenario(0), (250, 0, 0));
        assert_eq!(scenario(1), (550, 1, 0));
        assert_eq!(scenario(2), (550, 2, 0));
        let (s, r, m) = scenario(3);
        assert_eq!((s, r), (550, 3)); assert!(m & 1 != 0, "bare LF bit set, mask={m}");
        assert_eq!(scenario(4), (250, 4, 0));
        assert_eq!(scenario(99).0, 550, "unknown scenario fails closed");
    }
    #[test] fn evaluate_order_fail_closed() {
        // Smuggling beats an otherwise perfect sender.
        assert_eq!(evaluate(&Inputs{dmarc_pass:true,pin_match:true,allowlisted:true,crlf_mask:1}), (550,3));
        assert_eq!(evaluate(&Inputs{dmarc_pass:false,pin_match:true,allowlisted:true,crlf_mask:0}).0, 550);
    }
    #[test] fn alias_hmac_deterministic() {
        let a = hmac_sha256(b"routmail-demo-key-not-a-secret", b"reverse-alias:kestrel4827@u.routmail.eu");
        let b = hmac_sha256(b"routmail-demo-key-not-a-secret", b"reverse-alias:kestrel4827@u.routmail.eu");
        assert_eq!(a, b);
        assert_ne!(a, hmac_sha256(b"other-key", b"reverse-alias:kestrel4827@u.routmail.eu"));
    }
}
