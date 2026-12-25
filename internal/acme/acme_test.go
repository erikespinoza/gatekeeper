package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/erikespinoza/gatekeeper/internal/config"
)

type stubDNSProvider struct {
	presented bool
	cleaned   bool
}

func (s *stubDNSProvider) Present(_, _, _ string) error {
	s.presented = true
	return nil
}

func (s *stubDNSProvider) CleanUp(_, _, _ string) error {
	s.cleaned = true
	return nil
}

func TestWriteFileAtomic_Permissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	target := filepath.Join(dir, "key.pem")
	if err := writeFileAtomic(target, []byte("secret"), 0o600); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("file perm = %o, want 0600", fileInfo.Mode().Perm())
	}
}

func TestHTTP01MemoryProvider(t *testing.T) {
	p := NewHTTP01MemoryProvider()
	if err := p.Present("example.org", "tok123", "tok123.thumb"); err != nil {
		t.Fatalf("Present: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok123", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	if string(body) != "tok123.thumb" {
		t.Fatalf("body = %q, want tok123.thumb", string(body))
	}

	if err := p.CleanUp("example.org", "tok123", "tok123.thumb"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	rec2 := httptest.NewRecorder()
	p.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("after cleanup status = %d, want 404", rec2.Code)
	}
}

func TestDelayedDNSProvider(t *testing.T) {
	stub := &stubDNSProvider{}
	delay := 30 * time.Millisecond
	dp := NewDelayedDNSProvider(context.Background(), stub, delay)

	start := time.Now()
	if err := dp.Present("example.org", "tok", "ka"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if elapsed := time.Since(start); elapsed < delay {
		t.Fatalf("elapsed %v < delay %v", elapsed, delay)
	}
	if !stub.presented {
		t.Fatal("inner Present was not called")
	}
	if err := dp.CleanUp("example.org", "tok", "ka"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if !stub.cleaned {
		t.Fatal("inner CleanUp was not called")
	}
}

func TestDelayedDNSProvider_Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dp := NewDelayedDNSProvider(ctx, &stubDNSProvider{}, 5*time.Second)
	cancel()
	if err := dp.Present("example.org", "tok", "ka"); err == nil {
		t.Fatal("expected context cancel error, got nil")
	}
}

func TestManager_NeedsRenewal(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	m := &Manager{
		cfg: config.ACMEConfig{
			Domains:    []string{"gatekeeper.example.org"},
			StorageDir: dir,
		},
		now: func() time.Time { return now },
	}
	certPath := CertPath(dir)
	keyPath := KeyPath(dir)

	if !m.needsRenewal(certPath, keyPath) {
		t.Fatal("expected renewal when files are missing")
	}

	writeSelfSigned := func(notAfter time.Time, dnsNames []string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: dnsNames[0]},
			DNSNames:     dnsNames,
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     notAfter,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeSelfSigned(now.Add(60*24*time.Hour), []string{"gatekeeper.example.org"})
	if m.needsRenewal(certPath, keyPath) {
		t.Fatal("expected valid 60d cert NOT to need renewal")
	}

	writeSelfSigned(now.Add(10*24*time.Hour), []string{"gatekeeper.example.org"})
	if !m.needsRenewal(certPath, keyPath) {
		t.Fatal("expected 10d cert to need renewal")
	}

	writeSelfSigned(now.Add(60*24*time.Hour), []string{"other.example.org"})
	if !m.needsRenewal(certPath, keyPath) {
		t.Fatal("expected mismatched hostname cert to need renewal")
	}
}
