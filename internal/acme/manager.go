package acme

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns"
	"github.com/go-acme/lego/v4/registration"

	"github.com/erikespinoza/gatekeeper/internal/config"
	"github.com/erikespinoza/gatekeeper/internal/tlsx"
)

const (
	DefaultRenewalInterval = 12 * time.Hour
	DefaultRenewalWindow   = 30 * 24 * time.Hour
	DefaultHTTPTimeout     = 30 * time.Second
)

type acmeUser struct {
	email        string
	registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.registration }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// Manager handles initial ACME certificate issuance, atomic 0600 persistence,
// and periodic renewal feeding gatekeeper's TLS CertReloader.
type Manager struct {
	cfg      config.ACMEConfig
	reloader *tlsx.CertReloader
	http01   *HTTP01MemoryProvider
	logger   *slog.Logger
	now      func() time.Time
}

// NewManager creates an ACME Manager. When challenge_type is "http-01",
// HTTP01Handler() returns the in-process handler to mount on :8080.
func NewManager(cfg config.ACMEConfig, reloader *tlsx.CertReloader, logger *slog.Logger) (*Manager, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := EnsureStorageDir(cfg.StorageDir); err != nil {
		return nil, err
	}
	m := &Manager{
		cfg:      cfg,
		reloader: reloader,
		logger:   logger,
		now:      time.Now,
	}
	if cfg.ChallengeType == "http-01" {
		m.http01 = NewHTTP01MemoryProvider()
	}
	return m, nil
}

// SetReloader attaches a CertReloader after initial issuance when none existed
// at Manager construction time.
func (m *Manager) SetReloader(r *tlsx.CertReloader) {
	m.reloader = r
}

// HTTP01Handler returns the HTTP-01 challenge handler, or nil when not using http-01.
func (m *Manager) HTTP01Handler() http.Handler {
	if m.http01 == nil {
		return nil
	}
	return m.http01
}

// EnsureCertificate ensures a valid certificate covering cfg.Domains is
// present on disk and loaded into the CertReloader.
func (m *Manager) EnsureCertificate(ctx context.Context) error {
	certPath := CertPath(m.cfg.StorageDir)
	keyPath := KeyPath(m.cfg.StorageDir)

	if !m.needsRenewal(certPath, keyPath) {
		if m.reloader != nil {
			if err := m.reloader.Reload(); err != nil {
				return fmt.Errorf("reload existing acme cert: %w", err)
			}
		}
		return nil
	}

	return m.issueAndStore(ctx, certPath, keyPath)
}

// RunRenewalLoop periodically checks whether the stored certificate is due for
// renewal until ctx is cancelled.
func (m *Manager) RunRenewalLoop(ctx context.Context) {
	ticker := time.NewTicker(DefaultRenewalInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.EnsureCertificate(ctx); err != nil {
				m.logger.Error("acme renewal failed", "error", err)
			}
		}
	}
}

func (m *Manager) needsRenewal(certPath, keyPath string) bool {
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(tlsCert.Certificate) == 0 {
		return true
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return true
	}
	now := m.now()
	if now.Before(leaf.NotBefore) || now.Add(DefaultRenewalWindow).After(leaf.NotAfter) {
		return true
	}
	for _, domain := range m.cfg.Domains {
		if err := leaf.VerifyHostname(domain); err != nil {
			return true
		}
	}
	return false
}

func (m *Manager) issueAndStore(ctx context.Context, certPath, keyPath string) error {
	key, err := loadOrCreateAccountKey(m.cfg.StorageDir)
	if err != nil {
		return err
	}
	reg, err := loadAccountRegistration(m.cfg.StorageDir)
	if err != nil {
		return err
	}
	user := &acmeUser{
		registration: reg,
		key:          key,
	}

	legoCfg := lego.NewConfig(user)
	legoCfg.CADirURL = m.cfg.DirectoryURL
	legoCfg.Certificate.KeyType = certcrypto.EC256
	tr := &http.Transport{
		TLSClientConfig: tlsx.NewClientConfig(nil),
	}
	defer tr.CloseIdleConnections()
	legoCfg.HTTPClient = &http.Client{
		Timeout:   DefaultHTTPTimeout,
		Transport: tr,
	}

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return fmt.Errorf("create lego client: %w", err)
	}

	switch m.cfg.ChallengeType {
	case "http-01":
		if err := client.Challenge.SetHTTP01Provider(m.http01); err != nil {
			return fmt.Errorf("set http-01 provider: %w", err)
		}
	case "dns-01":
		rawProvider, err := dns.NewDNSChallengeProviderByName(m.cfg.DNSProvider)
		if err != nil {
			return fmt.Errorf("init dns-01 provider %q: %w", m.cfg.DNSProvider, err)
		}
		delayed := NewDelayedDNSProvider(ctx, rawProvider, m.cfg.DNSPropagationDelay)
		if err := client.Challenge.SetDNS01Provider(
			delayed,
			dns01.CondOption(true, dns01.AddDNSTimeout(DefaultHTTPTimeout)),
		); err != nil {
			return fmt.Errorf("set dns-01 provider: %w", err)
		}
	default:
		return fmt.Errorf("unsupported acme challenge_type %q", m.cfg.ChallengeType)
	}

	if user.registration == nil {
		kid := strings.TrimSpace(os.Getenv(m.cfg.EABKIDEnv))
		hmacKey := strings.TrimSpace(os.Getenv(m.cfg.EABHMACKeyEnv))
		var newReg *registration.Resource
		if kid != "" && hmacKey != "" {
			newReg, err = client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
				TermsOfServiceAgreed: true,
				Kid:                  kid,
				HmacEncoded:          hmacKey,
			})
		} else {
			newReg, err = client.Registration.Register(registration.RegisterOptions{
				TermsOfServiceAgreed: true,
			})
		}
		if err != nil {
			return fmt.Errorf("acme register: %w", err)
		}
		user.registration = newReg
		if err := saveAccountRegistration(m.cfg.StorageDir, newReg); err != nil {
			return err
		}
	}

	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: m.cfg.Domains,
		Bundle:  true,
	})
	if err != nil {
		return fmt.Errorf("acme obtain certificate: %w", err)
	}

	if err := writeFileAtomic(keyPath, res.PrivateKey, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(certPath, res.Certificate, 0o600); err != nil {
		return err
	}
	if m.reloader != nil {
		if err := m.reloader.Reload(); err != nil {
			return fmt.Errorf("reload issued acme cert: %w", err)
		}
	}
	m.logger.Info("acme certificate issued", "domains", m.cfg.Domains, "challenge", m.cfg.ChallengeType)
	return nil
}
