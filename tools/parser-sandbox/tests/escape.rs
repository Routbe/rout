//! Sandbox escape and overrun proofs. Every hostile guest below
//! must end in a rejection or a sandbox fault — never an acceptance,
//! never a host panic, never an unbounded run.

use parser_sandbox::{parse, run_module, Kind, Verdict};

fn wat(source: &str) -> Vec<u8> {
    // The dev-only `wat` feature lets Module::new accept WAT text.
    source.as_bytes().to_vec()
}

#[test]
fn pinned_guest_accepts_and_rejects_through_the_sandbox() {
    assert_eq!(
        parse(
            Kind::Svg,
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><rect/></svg>"
        ),
        Verdict::Accept
    );
    assert!(matches!(
        parse(Kind::Svg, b"<svg onload=\"alert(1)\"></svg>"),
        Verdict::Reject(_)
    ));
    assert_eq!(
        parse(Kind::CborAttestation, &vec![0u8; 65_537]),
        Verdict::TooLarge
    );
}

#[test]
fn guest_with_wasi_import_is_refused_before_instantiation() {
    // A guest that tries to reach the filesystem through WASI.
    let module = wat(r#"(module
             (import "wasi_snapshot_preview1" "fd_write"
               (func $fd_write (param i32 i32 i32 i32) (result i32)))
             (memory (export "memory") 1)
             (func (export "alloc") (param i32) (result i32) i32.const 0)
             (func (export "parse") (param i32 i32 i32) (result i32) i32.const 0))"#);
    let verdict = run_module(Kind::Svg, &module, b"<svg/>");
    assert!(matches!(verdict, Verdict::SandboxFault(_)), "{verdict:?}");
    assert!(!verdict.accepted());
}

#[test]
fn guest_with_host_import_is_refused() {
    let module = wat(r#"(module
             (import "env" "host" (func $host))
             (memory (export "memory") 1)
             (func (export "alloc") (param i32) (result i32) i32.const 0)
             (func (export "parse") (param i32 i32 i32) (result i32) i32.const 0))"#);
    assert!(matches!(
        run_module(Kind::Svg, &module, b"<svg/>"),
        Verdict::SandboxFault(_)
    ));
}

#[test]
fn infinite_loop_exhausts_fuel_and_fails_closed() {
    let module = wat(r#"(module
             (memory (export "memory") 1)
             (func (export "alloc") (param i32) (result i32) i32.const 0)
             (func (export "parse") (param i32 i32 i32) (result i32)
               (loop $forever (br $forever))
               i32.const 0))"#);
    let verdict = run_module(Kind::CborAttestation, &module, b"x");
    assert!(matches!(verdict, Verdict::SandboxFault(_)), "{verdict:?}");
}

#[test]
fn memory_bomb_hits_the_limiter() {
    // Grow far past the 32 MiB ceiling, then claim acceptance.
    // memory.grow returns -1 under the limiter; touching the memory
    // it could not get traps. Either way: no acceptance.
    let module = wat(r#"(module
             (memory (export "memory") 1)
             (func (export "alloc") (param i32) (result i32) i32.const 0)
             (func (export "parse") (param i32 i32 i32) (result i32)
               (drop (memory.grow (i32.const 4096)))
               (i32.store (i32.const 67108864) (i32.const 1))
               i32.const 0))"#);
    let verdict = run_module(Kind::Svg, &module, b"<svg/>");
    assert!(!verdict.accepted(), "{verdict:?}");
}

#[test]
fn out_of_bounds_and_unreachable_trap_as_rejections() {
    for body in [
        "(i32.store (i32.const 1048576) (i32.const 1)) i32.const 0",
        "unreachable",
    ] {
        let module = wat(&format!(
            r#"(module
                 (memory (export "memory") 1)
                 (func (export "alloc") (param i32) (result i32) i32.const 0)
                 (func (export "parse") (param i32 i32 i32) (result i32) {body}))"#
        ));
        let verdict = run_module(Kind::Svg, &module, b"<svg/>");
        assert!(matches!(verdict, Verdict::SandboxFault(_)), "{verdict:?}");
    }
}

#[test]
fn garbage_module_bytes_fail_closed() {
    assert!(matches!(
        run_module(Kind::Svg, b"not a wasm module", b"<svg/>"),
        Verdict::SandboxFault(_)
    ));
    assert!(matches!(
        run_module(Kind::Svg, &[], b"<svg/>"),
        Verdict::SandboxFault(_)
    ));
}
