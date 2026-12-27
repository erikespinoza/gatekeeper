package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

func makeTestCert(t *testing.T, cn string, notBefore, notAfter time.Time, ekus []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  ekus,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	return cert
}

func TestValidateClientCert(t *testing.T) {
	now := time.Now().UTC()
	valid := makeTestCert(t, "eespinoza", now.Add(-time.Minute), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	expired := makeTestCert(t, "eespinoza", now.Add(-2*time.Hour), now.Add(-time.Minute), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	serverOnly := makeTestCert(t, "eespinoza", now.Add(-time.Minute), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	emptyCN := makeTestCert(t, "", now.Add(-time.Minute), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	tests := []struct {
		name    string
		state   *tls.ConnectionState
		wantErr error
		wantCN  string
	}{
		{"nil state", nil, ErrNoVerifiedCert, ""},
		{"no chains", &tls.ConnectionState{}, ErrNoVerifiedCert, ""},
		{"expired", &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{expired}}}, ErrCertExpired, ""},
		{"missing clientAuth EKU", &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{serverOnly}}}, ErrMissingClientAuthEKU, ""},
		{"empty CN", &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{emptyCN}}}, ErrEmptyCN, ""},
		{"valid", &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{valid}}}, nil, "eespinoza"},
	}
	for _, tc := range tests {
		got, err := ValidateClientCert(tc.state, now)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got.Username != tc.wantCN {
			t.Errorf("%s: got (%+v, %v), want CN %q", tc.name, got, err, tc.wantCN)
		}
	}
}

func TestSessionStoreAndMTLSTTL(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	if got := MTLSTTL(16*time.Hour, now.Add(2*time.Hour), now); got != 2*time.Hour {
		t.Errorf("MTLSTTL(short) = %v, want 2h", got)
	}
	if got := MTLSTTL(16*time.Hour, now.Add(30*time.Hour), now); got != 16*time.Hour {
		t.Errorf("MTLSTTL(long) = %v, want 16h", got)
	}

	store := NewSessionStore()
	store.now = func() time.Time { return now }
	s, err := store.Create(Session{Identity: "alice", AuthMethod: "mtls", ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := store.Get(s.ID); err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	extended := now.Add(3 * time.Hour)
	updated, ok := store.UpdateExpiry(s.ID, extended)
	if !ok || !updated.ExpiresAt.Equal(extended) {
		t.Fatalf("UpdateExpiry() = (%+v, %v), want %v", updated, ok, extended)
	}
	if _, ok := store.UpdateExpiry("missing", extended); ok {
		t.Error("UpdateExpiry(missing) succeeded, want false")
	}
	now = now.Add(2 * time.Hour)
	if _, err := store.Get(s.ID); err != nil {
		t.Fatalf("Get(after extend) error = %v", err)
	}
	now = now.Add(2 * time.Hour)
	if _, ok := store.UpdateExpiry(s.ID, now.Add(time.Hour)); ok {
		t.Error("UpdateExpiry(expired) succeeded, want false")
	}
	if _, err := store.Get(s.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("Get(expired) = %v, want ErrSessionNotFound", err)
	}
}
