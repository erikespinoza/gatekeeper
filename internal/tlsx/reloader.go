package tlsx

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// CertReloader holds a TLS certificate and supports safe hot-reloading from
// disk (on mtime change or explicit Reload) and atomic in-memory replacement
// via SetCertificate (e.g., for ACME renewals). On reload failure, the last
// known-good certificate is preserved.
type CertReloader struct {
	certFile string
	keyFile  string

	mu          sync.RWMutex
	cert        *tls.Certificate
	certModTime time.Time
	keyModTime  time.Time
}

// NewCertReloader loads the initial key pair from certFile and keyFile.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	r := &CertReloader{
		certFile: certFile,
		keyFile:  keyFile,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload loads the certificate and private key from disk and atomically swaps
// the active certificate, preserving the previous certificate on error.
func (r *CertReloader) Reload() error {
	if r.certFile == "" || r.keyFile == "" {
		return errors.New("certFile and keyFile must be non-empty")
	}
	certInfo, err := os.Stat(r.certFile)
	if err != nil {
		return fmt.Errorf("stat %q: %w", r.certFile, err)
	}
	keyInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return fmt.Errorf("stat %q: %w", r.keyFile, err)
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load key pair (%q, %q): %w", r.certFile, r.keyFile, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cert = &cert
	r.certModTime = certInfo.ModTime()
	r.keyModTime = keyInfo.ModTime()
	return nil
}

// SetCertificate atomically replaces the active in-memory certificate.
func (r *CertReloader) SetCertificate(cert *tls.Certificate) error {
	if cert == nil {
		return errors.New("certificate must be non-nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cert = cert
	return nil
}

// GetCertificate implements crypto/tls.Config.GetCertificate. If certFile and
// keyFile are configured and either file's mtime changed, it attempts a reload
// and falls back to the last known-good certificate on error.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if r.certFile != "" && r.keyFile != "" {
		certInfo, certErr := os.Stat(r.certFile)
		keyInfo, keyErr := os.Stat(r.keyFile)
		if certErr == nil && keyErr == nil {
			r.mu.RLock()
			changed := !certInfo.ModTime().Equal(r.certModTime) || !keyInfo.ModTime().Equal(r.keyModTime)
			r.mu.RUnlock()
			if changed {
				_ = r.Reload()
			}
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return r.cert, nil
}
