package config

import (
	"testing"
	"time"
)

func TestLoadExampleConfigs(t *testing.T) {
	standalone, err := LoadFile("../../configs/standalone/config.yaml.example")
	if err != nil {
		t.Fatalf("LoadFile(standalone) error = %v", err)
	}
	if !standalone.UsesHTTP01() {
		t.Error("expected standalone example to use HTTP-01")
	}
	if standalone.Server.MaxSessions != DefaultMaxSessions || DefaultMaxSessions != 1024 {
		t.Errorf("standalone max_sessions = %d (default %d), want 1024", standalone.Server.MaxSessions, DefaultMaxSessions)
	}
	if !standalone.OIDC.VerifyUserInfoOnConnect {
		t.Error("expected verify_userinfo_on_connect to default true")
	}
	if standalone.OIDC.UserInfoReverifyInterval != DefaultUserInfoReverifyInterval || DefaultUserInfoReverifyInterval != 15*time.Minute {
		t.Errorf("userinfo_reverify_interval = %v (default %v), want 15m", standalone.OIDC.UserInfoReverifyInterval, DefaultUserInfoReverifyInterval)
	}
	if standalone.ACME.DirectoryURL != DefaultLetsEncryptDirectoryURL {
		t.Errorf("standalone directory_url = %q, want %q", standalone.ACME.DirectoryURL, DefaultLetsEncryptDirectoryURL)
	}

	proxy, err := LoadFile("../../configs/proxy/config.yaml.example")
	if err != nil {
		t.Fatalf("LoadFile(proxy) error = %v", err)
	}
	if proxy.UsesHTTP01() {
		t.Error("expected proxy DNS-01 example to drop HTTP-01 listener")
	}
	if proxy.ACME.DirectoryURL != DefaultLetsEncryptDirectoryURL {
		t.Errorf("proxy directory_url = %q, want %q", proxy.ACME.DirectoryURL, DefaultLetsEncryptDirectoryURL)
	}

	for _, p := range []string{
		"../../configs/standalone/config.yaml.zerossl.example",
		"../../configs/proxy/config.yaml.zerossl.example",
	} {
		z, err := LoadFile(p)
		if err != nil {
			t.Fatalf("LoadFile(%s) error = %v", p, err)
		}
		if z.ACME.DirectoryURL != "https://acme.zerossl.com/v2/DV90" {
			t.Errorf("%s directory_url = %q, want ZeroSSL URL", p, z.ACME.DirectoryURL)
		}
	}
}

func TestParse_RejectsSecretsAndInsecureConfig(t *testing.T) {
	bad := []struct {
		name string
		yaml string
	}{
		{"plaintext secret in oidc", "oidc:\n  client_secret: nope\n"},
		{"non-https issuer_url", "oidc:\n  issuer_url: http://idp.example\n  client_id: x\n"},
		{"non-https client_ca_url", "tls:\n  client_ca_urls:\n    - http://ca.example/ca.pem\n"},
		{"non-https acme directory_url", "acme:\n  enabled: true\n  directory_url: http://acme.example/dir\n  domains:\n    - a.example\n  challenge_type: http-01\n"},
		{"non-https relay_endpoint", "server:\n  relay_endpoint: http://relay.example\n"},
		{"missing relay_endpoint with mtls", "server:\n  mtls_listen_addr: :8022\ntls:\n  cert_file: a.crt\n  key_file: a.key\n  client_ca_certs:\n    - ca.pem\n"},
		{"capitalized bool in verify_userinfo_on_connect", "oidc:\n  verify_userinfo_on_connect: True\n"},
		{"yes bool in acme.enabled", "acme:\n  enabled: yes\n"},
		{"empty bool in acme.enabled", "acme:\n  enabled: \"\"\n"},
		{"empty int in max_sessions", "server:\n  max_sessions: \"\"\n"},
		{"empty listen_addr", "server:\n  listen_addr: \"\"\ntls:\n  cert_file: a.crt\n  key_file: a.key\n"},
		{"trailing garbage in max_sessions", "server:\n  max_sessions: 256abc\n"},
		{"negative max_sessions", "server:\n  max_sessions: -1\n"},
		{"negative userinfo_reverify_interval", "oidc:\n  issuer_url: https://idp.example\n  client_id: x\n  userinfo_reverify_interval: -1m\n"},
		{"unknown key", "bogus: true\n"},
		{"acme disabled without certs", "acme:\n  enabled: false\n"},
	}
	for _, tc := range bad {
		if _, err := Parse([]byte(tc.yaml)); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}
