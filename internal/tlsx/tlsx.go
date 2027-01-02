// Package tlsx provides hardened TLS 1.3 + post-quantum hybrid key exchange
// configuration, certificate hot-reloading, and dynamic client CA management.
package tlsx

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

const (
	// MinVersion enforces TLS 1.3 exclusively across inbound and outbound connections.
	MinVersion = tls.VersionTLS13
)

// SecureKEX prefers post-quantum hybrid key exchange groups aligned with
// Keymaster PR #322, falling back only to P-384 and P-521.
var SecureKEX = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.CurveP384,
	tls.CurveP521,
}

// NewServerConfig returns a hardened server *tls.Config enforcing TLS 1.3,
// SecureKEX, and the specified client authentication mode.
func NewServerConfig(clientAuth tls.ClientAuthType, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       MinVersion,
		CurvePreferences: append([]tls.CurveID(nil), SecureKEX...),
		ClientAuth:       clientAuth,
		ClientCAs:        clientCAs,
	}
}

// NewClientConfig returns a hardened outbound *tls.Config enforcing TLS 1.3 and
// SecureKEX. When rootCAs is nil, Go loads the system CA certificate bundle.
func NewClientConfig(rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       MinVersion,
		CurvePreferences: append([]tls.CurveID(nil), SecureKEX...),
		RootCAs:          rootCAs,
	}
}

// LoadCertPool loads one or more PEM files into an *x509.CertPool.
// It fails if any file is unreadable or contains no valid PEM certificates.
func LoadCertPool(paths []string) (*x509.CertPool, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read CA file %q: %w", p, err)
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("no valid PEM certificates in %q", p)
		}
	}
	if pool == nil {
		return nil, errors.New("empty CA pool")
	}
	return pool, nil
}

// CheckHTTPSRedirect permits up to 5 redirects strictly over https://.
func CheckHTTPSRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	if strings.ToLower(req.URL.Scheme) != "https" {
		return fmt.Errorf("refusing redirect to non-HTTPS URL %q", req.URL.Scheme)
	}
	return nil
}
