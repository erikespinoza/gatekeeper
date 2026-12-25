package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"time"
)

var (
	ErrNoVerifiedCert       = errors.New("no verified client certificate")
	ErrCertExpired          = errors.New("client certificate not valid at current time")
	ErrMissingClientAuthEKU = errors.New("client certificate missing clientAuth EKU")
	ErrEmptyCN              = errors.New("client certificate has empty Subject CN")
)

// CertIdentity holds identity attributes extracted from a verified client cert.
type CertIdentity struct {
	Username string
	NotAfter time.Time
}

// ValidateClientCert checks the verified peer leaf certificate's validity window,
// clientAuth EKU, and Subject.CN.
func ValidateClientCert(state *tls.ConnectionState, now time.Time) (*CertIdentity, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil, ErrNoVerifiedCert
	}
	leaf := state.VerifiedChains[0][0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, ErrCertExpired
	}
	if !hasClientAuthEKU(leaf) {
		return nil, ErrMissingClientAuthEKU
	}
	cn := strings.TrimSpace(leaf.Subject.CommonName)
	if cn == "" {
		return nil, ErrEmptyCN
	}
	return &CertIdentity{
		Username: cn,
		NotAfter: leaf.NotAfter,
	}, nil
}

func hasClientAuthEKU(cert *x509.Certificate) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}
