package config

import "testing"

func TestLoadExampleConfigs(t *testing.T) {
	standalone, err := LoadFile("../../configs/standalone/config.yaml.example")
	if err != nil {
		t.Fatalf("LoadFile(standalone) error = %v", err)
	}
	if !standalone.UsesHTTP01() {
		t.Error("expected standalone example to use HTTP-01")
	}
	if !standalone.OIDC.VerifyUserInfoOnConnect {
		t.Error("expected verify_userinfo_on_connect to default true")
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
		{"unknown key", "bogus: true\n"},
		{"acme disabled without certs", "acme:\n  enabled: false\n"},
	}
	for _, tc := range bad {
		if _, err := Parse([]byte(tc.yaml)); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}
