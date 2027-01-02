// Package config loads and strictly validates gatekeeper's YAML configuration.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultListenAddr               = ":8443"
	DefaultMTLSListenAddr           = ":8022"
	DefaultHTTP01ListenAddr         = ":8080"
	DefaultMaxSessions              = 1024
	DefaultMaxSessionAge            = 16 * time.Hour
	DefaultReconnectGrace           = 2 * time.Minute
	DefaultDialTimeout              = 10 * time.Second
	DefaultOIDCSessionTTL           = 15 * time.Minute
	DefaultUserInfoReverifyInterval = 15 * time.Minute
	DefaultOIDCTimeout              = 10 * time.Second
	DefaultLetsEncryptDirectoryURL  = "https://acme-v02.api.letsencrypt.org/directory"
	DefaultACMEStorageDir           = "/var/lib/gatekeeper/acme"
	DefaultDNSPropagationDelay      = 60 * time.Second
)

var (
	DefaultTrustedProxyCIDRs         = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	DefaultObservabilityAllowedCIDRs = []string{"127.0.0.1/32", "::1/128"}
	// DefaultAllowedExtensionIDs allows the official Chrome Web Store Secure Shell (nassh/hterm) extension.
	DefaultAllowedExtensionIDs = []string{"iodihamcpbpeioajjeobimgagajmlibd"}
)

type Config struct {
	Server         ServerConfig
	TLS            TLSConfig
	ACME           ACMEConfig
	OIDC           OIDCConfig
	RBACPolicyFile string
}

type ServerConfig struct {
	ListenAddr                string
	MTLSListenAddr            string
	RelayEndpoint             string
	MaxSessions               int
	MaxSessionAge             time.Duration
	ReconnectGrace            time.Duration
	DialTimeout               time.Duration
	TrustedProxyCIDRs         []string
	ObservabilityAllowedCIDRs []string
	AllowedExtensionIDs       []string
}

type TLSConfig struct {
	CertFile      string
	KeyFile       string
	ClientCACerts []string
	ClientCAURLs  []string
}

type ACMEConfig struct {
	Enabled             bool
	DirectoryURL        string
	Domains             []string
	StorageDir          string
	ChallengeType       string // "http-01" or "dns-01"
	HTTP01ListenAddr    string
	DNSProvider         string
	DNSPropagationDelay time.Duration
	EABKIDEnv           string
	EABHMACKeyEnv       string
}

type OIDCConfig struct {
	IssuerURL                string
	ClientID                 string
	ClientSecretEnv          string
	RedirectURI              string
	Scopes                   []string
	CACertFile               string
	VerifyUserInfoOnConnect  bool
	UserInfoReverifyInterval time.Duration
	SessionTTL               time.Duration
	Timeout                  time.Duration
}

// Defaults returns a Config populated with secure defaults.
func Defaults() *Config {
	return &Config{
		Server: ServerConfig{
			ListenAddr:                DefaultListenAddr,
			MTLSListenAddr:            DefaultMTLSListenAddr,
			MaxSessions:               DefaultMaxSessions,
			MaxSessionAge:             DefaultMaxSessionAge,
			ReconnectGrace:            DefaultReconnectGrace,
			DialTimeout:               DefaultDialTimeout,
			ObservabilityAllowedCIDRs: append([]string(nil), DefaultObservabilityAllowedCIDRs...),
			AllowedExtensionIDs:       append([]string(nil), DefaultAllowedExtensionIDs...),
		},
		ACME: ACMEConfig{
			DirectoryURL:        DefaultLetsEncryptDirectoryURL,
			StorageDir:          DefaultACMEStorageDir,
			HTTP01ListenAddr:    DefaultHTTP01ListenAddr,
			DNSPropagationDelay: DefaultDNSPropagationDelay,
			EABKIDEnv:           "ACME_EAB_KID",
			EABHMACKeyEnv:       "ACME_EAB_HMAC_KEY",
		},
		OIDC: OIDCConfig{
			ClientSecretEnv:          "OIDC_CLIENT_SECRET",
			Scopes:                   []string{"openid", "email", "profile", "groups"},
			VerifyUserInfoOnConnect:  true,
			UserInfoReverifyInterval: DefaultUserInfoReverifyInterval,
			SessionTTL:               DefaultOIDCSessionTTL,
			Timeout:                  DefaultOIDCTimeout,
		},
	}
}

// Validate enforces all security and structural invariants.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}
	if strings.TrimSpace(c.Server.ListenAddr) == "" {
		return errors.New("server.listen_addr must not be empty")
	}
	if c.Server.DialTimeout <= 0 {
		return errors.New("server.dial_timeout must be > 0")
	}
	if c.Server.MaxSessions < 0 {
		return errors.New("server.max_sessions must be >= 0")
	}
	if c.Server.MaxSessionAge < 0 {
		return errors.New("server.max_session_age must be >= 0")
	}
	if c.Server.ReconnectGrace < 0 {
		return errors.New("server.reconnect_grace must be >= 0")
	}
	for _, raw := range c.Server.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(raw)); err != nil {
			return fmt.Errorf("invalid server.trusted_proxy_cidrs entry %q: %w", raw, err)
		}
	}
	for _, raw := range c.Server.ObservabilityAllowedCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(raw)); err != nil {
			return fmt.Errorf("invalid server.observability_allowed_cidrs entry %q: %w", raw, err)
		}
	}
	for _, u := range c.TLS.ClientCAURLs {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
			return fmt.Errorf("tls.client_ca_urls entry %q must use https://", u)
		}
	}
	if c.Server.MTLSListenAddr != "" {
		if len(c.TLS.ClientCACerts) == 0 && len(c.TLS.ClientCAURLs) == 0 {
			return errors.New("mTLS listener requires tls.client_ca_certs or tls.client_ca_urls")
		}
		if strings.TrimSpace(c.Server.RelayEndpoint) == "" {
			return errors.New("server.relay_endpoint is required when server.mtls_listen_addr is set")
		}
	}
	if ep := strings.TrimSpace(c.Server.RelayEndpoint); ep != "" {
		if !strings.HasPrefix(strings.ToLower(ep), "https://") {
			return fmt.Errorf("server.relay_endpoint %q must use https://", ep)
		}
	}
	if c.ACME.Enabled {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.ACME.DirectoryURL)), "https://") {
			return fmt.Errorf("acme.directory_url %q must use https://", c.ACME.DirectoryURL)
		}
		if len(c.ACME.Domains) == 0 {
			return errors.New("acme.domains must be non-empty when acme.enabled is true")
		}
		if c.ACME.ChallengeType != "http-01" && c.ACME.ChallengeType != "dns-01" {
			return fmt.Errorf("acme.challenge_type must be \"http-01\" or \"dns-01\", got %q", c.ACME.ChallengeType)
		}
		if c.ACME.ChallengeType == "dns-01" && strings.TrimSpace(c.ACME.DNSProvider) == "" {
			return errors.New("acme.dns_provider is required for dns-01")
		}
		if c.ACME.DNSPropagationDelay <= 0 {
			return errors.New("acme.dns_propagation_delay must be > 0")
		}
	} else {
		if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
			return errors.New("tls.cert_file and tls.key_file are required when acme.enabled is false")
		}
	}
	if c.OIDC.IssuerURL != "" {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.OIDC.IssuerURL)), "https://") {
			return fmt.Errorf("oidc.issuer_url %q must use https://", c.OIDC.IssuerURL)
		}
		if strings.TrimSpace(c.OIDC.ClientID) == "" {
			return errors.New("oidc.client_id is required when oidc.issuer_url is set")
		}
		if c.OIDC.Timeout <= 0 {
			return errors.New("oidc.timeout must be > 0")
		}
		if !c.OIDC.VerifyUserInfoOnConnect && c.OIDC.SessionTTL <= 0 {
			return errors.New("oidc.session_ttl must be > 0 when verify_userinfo_on_connect is false")
		}
		if c.OIDC.UserInfoReverifyInterval < 0 {
			return errors.New("oidc.userinfo_reverify_interval must be >= 0")
		}
	}
	return nil
}

// UsesHTTP01 reports whether the plain-HTTP ACME HTTP-01 listener should start.
// When false, port 80 / :8080 must NOT be bound.
func (c *Config) UsesHTTP01() bool {
	return c != nil && c.ACME.Enabled && c.ACME.ChallengeType == "http-01"
}

// LoadFile reads, parses, and validates a YAML config file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

// Parse parses gatekeeper's YAML config format strictly (rejecting unknown keys)
// and validates all invariants.
func Parse(data []byte) (*Config, error) {
	cfg := Defaults()
	section := ""
	listKey := ""
	obsSeen := false
	extSeen := false
	scopesSeen := false

	for idx, raw := range strings.Split(string(data), "\n") {
		lineNo := idx + 1
		stripped := stripComment(raw)
		trimmed := strings.TrimSpace(stripped)
		if trimmed == "" {
			continue
		}
		indent := countIndent(stripped)

		if indent == 0 {
			listKey = ""
			key, val, ok := splitKV(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: expected key: value", lineNo)
			}
			switch key {
			case "server", "tls", "acme", "oidc":
				section = key
			case "rbac_policy_file":
				cfg.RBACPolicyFile = unquote(val)
				section = ""
			default:
				return nil, fmt.Errorf("line %d: unknown top-level key %q", lineNo, key)
			}
			continue
		}

		if strings.HasPrefix(trimmed, "- ") {
			item := unquote(strings.TrimSpace(trimmed[2:]))
			if err := appendListItem(cfg, section, listKey, item, lineNo); err != nil {
				return nil, err
			}
			continue
		}

		key, rawVal, ok := splitKV(trimmed)
		if !ok {
			return nil, fmt.Errorf("line %d: expected key: value", lineNo)
		}
		listKey = key
		val := unquote(rawVal)

		if section == "server" && key == "observability_allowed_cidrs" && !obsSeen {
			obsSeen = true
			cfg.Server.ObservabilityAllowedCIDRs = nil
		}
		if section == "server" && key == "allowed_extension_ids" && !extSeen {
			extSeen = true
			cfg.Server.AllowedExtensionIDs = nil
		}
		if section == "oidc" && key == "scopes" && !scopesSeen {
			scopesSeen = true
			cfg.OIDC.Scopes = nil
		}
		if err := applyKV(cfg, section, key, rawVal, val, lineNo); err != nil {
			return nil, err
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func appendListItem(cfg *Config, section, key, item string, lineNo int) error {
	switch section + "." + key {
	case "server.trusted_proxy_cidrs":
		cfg.Server.TrustedProxyCIDRs = append(cfg.Server.TrustedProxyCIDRs, item)
	case "server.observability_allowed_cidrs":
		cfg.Server.ObservabilityAllowedCIDRs = append(cfg.Server.ObservabilityAllowedCIDRs, item)
	case "server.allowed_extension_ids":
		cfg.Server.AllowedExtensionIDs = append(cfg.Server.AllowedExtensionIDs, item)
	case "tls.client_ca_certs":
		cfg.TLS.ClientCACerts = append(cfg.TLS.ClientCACerts, item)
	case "tls.client_ca_urls":
		cfg.TLS.ClientCAURLs = append(cfg.TLS.ClientCAURLs, item)
	case "acme.domains":
		cfg.ACME.Domains = append(cfg.ACME.Domains, item)
	case "oidc.scopes":
		cfg.OIDC.Scopes = append(cfg.OIDC.Scopes, item)
	default:
		return fmt.Errorf("line %d: unexpected list item under %s.%s", lineNo, section, key)
	}
	return nil
}

func isBlockListKey(section, key string) bool {
	switch section + "." + key {
	case "server.trusted_proxy_cidrs",
		"server.observability_allowed_cidrs",
		"server.allowed_extension_ids",
		"tls.client_ca_certs",
		"tls.client_ca_urls",
		"acme.domains",
		"oidc.scopes":
		return true
	default:
		return false
	}
}

func applyKV(cfg *Config, section, key, rawVal, val string, lineNo int) error {
	if rawVal == "" && isBlockListKey(section, key) {
		return nil
	}
	if val == "" && section == "server" && key == "mtls_listen_addr" {
		cfg.Server.MTLSListenAddr = ""
		return nil
	}
	var err error
	switch section + "." + key {
	case "server.listen_addr":
		cfg.Server.ListenAddr = val
	case "server.mtls_listen_addr":
		cfg.Server.MTLSListenAddr = val
	case "server.relay_endpoint":
		cfg.Server.RelayEndpoint = val
	case "server.max_sessions":
		cfg.Server.MaxSessions, err = strconv.Atoi(val)
	case "server.max_session_age":
		cfg.Server.MaxSessionAge, err = time.ParseDuration(val)
	case "server.reconnect_grace":
		cfg.Server.ReconnectGrace, err = time.ParseDuration(val)
	case "server.dial_timeout":
		cfg.Server.DialTimeout, err = time.ParseDuration(val)
	case "tls.cert_file":
		cfg.TLS.CertFile = val
	case "tls.key_file":
		cfg.TLS.KeyFile = val
	case "acme.enabled":
		cfg.ACME.Enabled, err = parseBool(val)
	case "acme.directory_url":
		cfg.ACME.DirectoryURL = val
	case "acme.storage_dir":
		cfg.ACME.StorageDir = val
	case "acme.challenge_type":
		cfg.ACME.ChallengeType = val
	case "acme.http01_listen_addr":
		cfg.ACME.HTTP01ListenAddr = val
	case "acme.dns_provider":
		cfg.ACME.DNSProvider = val
	case "acme.dns_propagation_delay":
		cfg.ACME.DNSPropagationDelay, err = time.ParseDuration(val)
	case "acme.eab_kid_env":
		cfg.ACME.EABKIDEnv = val
	case "acme.eab_hmac_key_env":
		cfg.ACME.EABHMACKeyEnv = val
	case "oidc.issuer_url":
		cfg.OIDC.IssuerURL = val
	case "oidc.client_id":
		cfg.OIDC.ClientID = val
	case "oidc.client_secret_env":
		cfg.OIDC.ClientSecretEnv = val
	case "oidc.redirect_uri":
		cfg.OIDC.RedirectURI = val
	case "oidc.scopes":
		cfg.OIDC.Scopes = parseInlineList(val)
	case "oidc.ca_cert_file":
		cfg.OIDC.CACertFile = val
	case "oidc.verify_userinfo_on_connect":
		cfg.OIDC.VerifyUserInfoOnConnect, err = parseBool(val)
	case "oidc.userinfo_reverify_interval":
		cfg.OIDC.UserInfoReverifyInterval, err = time.ParseDuration(val)
	case "oidc.session_ttl":
		cfg.OIDC.SessionTTL, err = time.ParseDuration(val)
	case "oidc.timeout":
		cfg.OIDC.Timeout, err = time.ParseDuration(val)
	case "oidc.client_secret", "acme.eab_hmac_key", "acme.eab_kid":
		return fmt.Errorf("line %d: secret field %s.%s is forbidden in YAML; use *_env instead", lineNo, section, key)
	default:
		return fmt.Errorf("line %d: unknown key %s.%s", lineNo, section, key)
	}
	if err != nil {
		return fmt.Errorf("line %d: invalid value %q for %s.%s: %w", lineNo, val, section, key, err)
	}
	return nil
}

func stripComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func countIndent(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func splitKV(s string) (key, val string, ok bool) {
	idx := strings.IndexByte(s, ':')
	if idx < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func parseBool(s string) (bool, error) {
	switch s {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("expected \"true\" or \"false\", got %q", s)
	}
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseInlineList(s string) []string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return nil
		}
		parts := strings.Split(inner, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if v := unquote(p); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	return []string{unquote(s)}
}
