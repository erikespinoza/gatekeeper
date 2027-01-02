package httpx

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProxyConfig_StandaloneIgnoresForwardedHeaders(t *testing.T) {
	pc, err := NewProxyConfig(nil)
	if err != nil {
		t.Fatalf("NewProxyConfig(nil) error = %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://gatekeeper.local/", nil)
	r.RemoteAddr = "10.0.0.5:443"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "evil.example")
	if got := pc.ClientIP(r); got != "10.0.0.5" {
		t.Errorf("standalone ClientIP() = %q, want 10.0.0.5", got)
	}
	if got := pc.Scheme(r); got != "http" {
		t.Errorf("standalone Scheme() = %q, want http", got)
	}
	if got := pc.Host(r); got != "gatekeeper.local" {
		t.Errorf("standalone Host() = %q, want gatekeeper.local", got)
	}
}

func TestProxyConfig_TrustedMultiHop(t *testing.T) {
	pc, err := NewProxyConfig([]string{"10.0.0.0/8", "192.168.0.0/16"})
	if err != nil {
		t.Fatalf("NewProxyConfig() error = %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	r.RemoteAddr = "10.0.0.2:443"
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.9, 192.168.1.10")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "relay.example.org")
	if got := pc.ClientIP(r); got != "198.51.100.9" {
		t.Errorf("ClientIP() = %q, want 198.51.100.9", got)
	}
	if got := pc.Scheme(r); got != "https" {
		t.Errorf("Scheme() = %q, want https", got)
	}
	if got := pc.Host(r); got != "relay.example.org" {
		t.Errorf("Host() = %q, want relay.example.org", got)
	}

	// Invalid X-Forwarded-Proto falls back to TLS state.
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("X-Forwarded-Proto", "javascript")
	if got := pc.Scheme(r); got != "https" {
		t.Errorf("invalid proto Scheme() = %q, want https", got)
	}

	// Malformed rightmost X-Forwarded-For entry must fail closed to direct peer IP.
	r.Header.Set("X-Forwarded-For", "1.2.3.4, not-an-ip")
	if got := pc.ClientIP(r); got != "10.0.0.2" {
		t.Errorf("malformed XFF ClientIP() = %q, want 10.0.0.2", got)
	}
}

func TestObservability_LocalhostOnly(t *testing.T) {
	mux := http.NewServeMux()
	var m Metrics
	m.RequestsTotal.Add(5)
	m.AuthSuccessMTLS.Add(2)
	m.AuthzDeny.Add(1)
	ready := false
	RegisterObservability(mux, nil, func() bool { return ready }, &m)

	// Non-localhost and spoofed X-Forwarded-For must be denied.
	for _, remote := range []string{"10.0.0.5:1234", "203.0.113.10:1234"} {
		for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.RemoteAddr = remote
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s from %s = %d, want 403", path, remote, w.Code)
			}
		}
	}

	// /readyz transitions 503 -> 200 on localhost.
	r := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	r.RemoteAddr = "[::1]:9999"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz (not ready) = %d, want 503", w.Code)
	}
	ready = true
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("/readyz (ready) = %d, want 200", w.Code)
	}

	// /metrics returns Prometheus text format.
	r = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r.RemoteAddr = "127.0.0.1:9999"
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	body := w.Body.String()
	for _, want := range []string{
		"gatekeeper_requests_total 5",
		`gatekeeper_auth_success_total{method="mtls"} 2`,
		`gatekeeper_authz_total{outcome="deny"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q in:\n%s", want, body)
		}
	}
}
