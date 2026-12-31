// ROUT Track 2A PQ-TLS edge proof (Draft, isolated).
//
// Go 1.24+ crypto/tls enables the hybrid X25519MLKEM768 key exchange by
// default; Caddy 2.10+ inherits that. The silent failure mode is an
// explicit curve list that omits the hybrid group (Go CurvePreferences /
// Caddy `curves x25519 secp256r1`). This program proves negotiation
// behaviourally: a client offering ONLY X25519MLKEM768 can only complete
// a handshake if the server actually negotiates that group, and must fail
// against a classical-only server. No claim is made from config text alone.
//
// Usage: pqtls dial <host:port> <mlkem|x25519> [expect-ok|expect-fail]
// The dial uses InsecureSkipVerify because CI servers use a local test
// certificate (Caddy `tls internal`); this proves key-exchange
// negotiation only, never certificate trust. Attribution: ROUT / Delplanche.
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func group(name string) (tls.CurveID, error) {
	switch name {
	case "mlkem":
		return tls.X25519MLKEM768, nil
	case "x25519":
		return tls.X25519, nil
	default:
		return 0, fmt.Errorf("unknown group %q (want mlkem|x25519)", name)
	}
}

// dialOnce offers exactly one key-exchange group and reports whether the
// TLS 1.3 handshake (and a minimal HTTP request) succeeded.
func dialOnce(addr string, g tls.CurveID) error {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{g},
		InsecureSkipVerify: true, // CI test cert only; see package doc.
		ServerName:         "localhost",
		NextProtos:         []string{"http/1.1"},
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.Handshake(); err != nil {
		return err
	}
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		return fmt.Errorf("negotiated TLS version %#x, want TLS 1.3", state.Version)
	}
	req := "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return err
	}
	if n < 12 || string(buf[:12]) != "HTTP/1.1 200" && string(buf[:9]) != "HTTP/1.1 " {
		return fmt.Errorf("unexpected HTTP response: %q", string(buf[:n]))
	}
	return nil
}

func main() {
	if len(os.Args) < 4 || os.Args[1] != "dial" {
		fmt.Fprintln(os.Stderr, "usage: pqtls dial <host:port> <mlkem|x25519> [expect-ok|expect-fail]")
		os.Exit(2)
	}
	g, err := group(os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	expectFail := len(os.Args) > 4 && os.Args[4] == "expect-fail"
	err = dialOnce(os.Args[2], g)
	if expectFail {
		if err == nil {
			fmt.Printf("PQ-TLS FAIL: %s-only client unexpectedly succeeded against %s\n", os.Args[3], os.Args[2])
			os.Exit(1)
		}
		fmt.Printf("PQ-TLS PASS: %s-only client correctly refused by %s (%v)\n", os.Args[3], os.Args[2], err)
		return
	}
	if err != nil {
		fmt.Printf("PQ-TLS FAIL: %s-only client refused by %s: %v\n", os.Args[3], os.Args[2], err)
		os.Exit(1)
	}
	fmt.Printf("PQ-TLS PASS: %s-only client negotiated TLS 1.3 with %s\n", os.Args[3], os.Args[2])
}
