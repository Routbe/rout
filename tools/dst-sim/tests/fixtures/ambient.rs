// Negative fixture for scripts/check-no-ambient.sh: this file is
// never compiled (it lives under tests/fixtures, not a test target).
// CI copies it to a temp dir and requires the gate to FAIL on it,
// proving the gate can actually catch ambient access.
fn forbidden() {
    let _now = std::time::SystemTime::now();
    let _sock = std::net::TcpStream::connect("127.0.0.1:9");
    std::thread::sleep(std::time::Duration::from_millis(1));
}
