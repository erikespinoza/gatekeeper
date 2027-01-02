package tlsx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeSelfSignedCert(t *testing.T, dir, prefix, cn string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey() error = %v", err)
	}
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatalf("WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}
	return certPath, keyPath
}

func TestTLS13Enforcement(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedCert(t, dir, "server", "localhost")
	reloader, err := NewCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatalf("NewCertReloader() error = %v", err)
	}
	cfg := NewServerConfig(tls.NoClientCert, nil)
	cfg.GetCertificate = reloader.GetCertificate

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen() error = %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()

	// TLS 1.2 must be rejected.
	if conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		MaxVersion:         tls.VersionTLS12,
	}); err == nil {
		_ = conn.Close()
		t.Fatal("expected TLS 1.2 handshake to fail")
	}

	// TLS 1.3 must succeed.
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("expected TLS 1.3 handshake to succeed: %v", err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().Version; got != tls.VersionTLS13 {
		t.Errorf("negotiated TLS version = %x, want %x", got, tls.VersionTLS13)
	}
}

func TestCertReloader(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedCert(t, dir, "active", "cert-one")
	reloader, err := NewCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatalf("NewCertReloader() error = %v", err)
	}
	getCN := func() string {
		t.Helper()
		c, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatalf("GetCertificate() error = %v", err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatalf("ParseCertificate() error = %v", err)
		}
		return leaf.Subject.CommonName
	}
	if got := getCN(); got != "cert-one" {
		t.Fatalf("initial CN = %q, want cert-one", got)
	}

	// Corrupt PEM must error and preserve last known-good cert.
	_ = os.WriteFile(certFile, []byte("not-pem"), 0600)
	if err := reloader.Reload(); err == nil {
		t.Fatal("expected error on corrupt PEM")
	}
	if got := getCN(); got != "cert-one" {
		t.Fatalf("CN after failed reload = %q, want cert-one", got)
	}

	// Valid in-memory replacement swaps cleanly.
	c2, k2 := writeSelfSignedCert(t, dir, "next", "cert-two")
	cert2, err := tls.LoadX509KeyPair(c2, k2)
	if err != nil {
		t.Fatalf("LoadX509KeyPair() error = %v", err)
	}
	if err := reloader.SetCertificate(&cert2); err != nil {
		t.Fatalf("SetCertificate() error = %v", err)
	}
	if got := getCN(); got != "cert-two" {
		t.Fatalf("CN after SetCertificate = %q, want cert-two", got)
	}
}

func TestCAStore(t *testing.T) {
	dir := t.TempDir()
	certFile, _ := writeSelfSignedCert(t, dir, "ca", "test-ca")
	pemBytes, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	if _, err := NewCAStore(nil, []string{"http://insecure.example/ca.pem"}, nil); err == nil {
		t.Fatal("expected error for non-HTTPS client CA URL")
	}

	status := http.StatusOK
	body := pemBytes
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	store, err := NewCAStore([]string{certFile}, []string{srv.URL + "/ca"}, srv.Client())
	if err != nil {
		t.Fatalf("NewCAStore() error = %v", err)
	}
	if err := store.Refresh(context.Background()); err != nil {
		t.Fatalf("initial Refresh() error = %v", err)
	}
	first := store.Pool()
	if first == nil {
		t.Fatal("expected non-nil pool")
	}

	status = http.StatusInternalServerError
	if err := store.Refresh(context.Background()); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	if store.Pool() != first {
		t.Fatal("expected last known-good pool to be preserved")
	}
}

func TestCheckHTTPSRedirect(t *testing.T) {
	httpsReq := httptest.NewRequest(http.MethodGet, "https://example.org/next", nil)
	httpReq := httptest.NewRequest(http.MethodGet, "http://example.org/downgrade", nil)

	if err := CheckHTTPSRedirect(httpsReq, []*http.Request{httpsReq}); err != nil {
		t.Fatalf("expected valid https redirect allowed, got %v", err)
	}
	if err := CheckHTTPSRedirect(httpReq, []*http.Request{httpsReq}); err == nil {
		t.Fatal("expected http downgrade redirect rejected")
	}
	tooMany := []*http.Request{httpsReq, httpsReq, httpsReq, httpsReq, httpsReq}
	if err := CheckHTTPSRedirect(httpsReq, tooMany); err == nil {
		t.Fatal("expected redirect chain >= 5 rejected")
	}
}
