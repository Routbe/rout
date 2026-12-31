package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// Go edge: X25519MLKEM768-only client vs PQ server (must pass) and vs
// classical-only server (must fail). This is the behavioural proof that
// the hybrid group is really negotiated, not merely configured.
func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func serve(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{testCert(t)},
		CurvePreferences: curves,
		NextProtos:       []string{"http/1.1"},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestPQTLSEdge(t *testing.T) {
	pq := serve(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256})
	if err := dialOnce(pq, tls.X25519MLKEM768); err != nil {
		t.Fatalf("MLKEM-only client vs PQ Go edge: %v", err)
	}
	if err := dialOnce(pq, tls.X25519); err != nil {
		t.Fatalf("classical fallback vs PQ Go edge: %v", err)
	}

	classical := serve(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	if err := dialOnce(classical, tls.X25519MLKEM768); err == nil {
		t.Fatal("MLKEM-only client unexpectedly succeeded vs classical-only edge (proof would be vacuous)")
	}
	if err := dialOnce(classical, tls.X25519); err != nil {
		t.Fatalf("classical client vs classical edge: %v", err)
	}

	// Go defaults (CurvePreferences nil) must include the hybrid group.
	def := serve(t, nil)
	if err := dialOnce(def, tls.X25519MLKEM768); err != nil {
		t.Fatalf("MLKEM-only client vs Go-default edge: %v", err)
	}
}
