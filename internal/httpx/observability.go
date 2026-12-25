package httpx

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
)

// DefaultObservabilityAllowedCIDRs restricts /healthz, /readyz, and /metrics
// to localhost only when not explicitly overridden.
var DefaultObservabilityAllowedCIDRs = []string{
	"127.0.0.1/32",
	"::1/128",
}

// ParseAllowlist parses CIDR prefixes, defaulting to localhost only when empty.
func ParseAllowlist(cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) == 0 {
		cidrs = DefaultObservabilityAllowedCIDRs
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid observability_allowed_cidr %q: %w", raw, err)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes, nil
}

func peerAllowed(remoteAddr string, allowlist []netip.Prefix) bool {
	addr, _ := remoteAddrIP(remoteAddr)
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range allowlist {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Metrics holds lock-free counters exposed via /metrics in Prometheus text
// exposition format 0.0.4.
type Metrics struct {
	RequestsTotal   atomic.Uint64
	AuthSuccessMTLS atomic.Uint64
	AuthSuccessOIDC atomic.Uint64
	AuthFailureMTLS atomic.Uint64
	AuthFailureOIDC atomic.Uint64
	AuthzAllow      atomic.Uint64
	AuthzDeny       atomic.Uint64
	ActiveSessions  atomic.Int64
}

// WritePrometheus writes metrics in Prometheus text exposition format.
func (m *Metrics) WritePrometheus(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if m == nil {
		return
	}
	fmt.Fprintf(w, "# TYPE gatekeeper_requests_total counter\n")
	fmt.Fprintf(w, "gatekeeper_requests_total %d\n", m.RequestsTotal.Load())
	fmt.Fprintf(w, "# TYPE gatekeeper_auth_success_total counter\n")
	fmt.Fprintf(w, "gatekeeper_auth_success_total{method=\"mtls\"} %d\n", m.AuthSuccessMTLS.Load())
	fmt.Fprintf(w, "gatekeeper_auth_success_total{method=\"oidc\"} %d\n", m.AuthSuccessOIDC.Load())
	fmt.Fprintf(w, "# TYPE gatekeeper_auth_failure_total counter\n")
	fmt.Fprintf(w, "gatekeeper_auth_failure_total{method=\"mtls\"} %d\n", m.AuthFailureMTLS.Load())
	fmt.Fprintf(w, "gatekeeper_auth_failure_total{method=\"oidc\"} %d\n", m.AuthFailureOIDC.Load())
	fmt.Fprintf(w, "# TYPE gatekeeper_authz_total counter\n")
	fmt.Fprintf(w, "gatekeeper_authz_total{outcome=\"allow\"} %d\n", m.AuthzAllow.Load())
	fmt.Fprintf(w, "gatekeeper_authz_total{outcome=\"deny\"} %d\n", m.AuthzDeny.Load())
	fmt.Fprintf(w, "# TYPE gatekeeper_active_sessions gauge\n")
	fmt.Fprintf(w, "gatekeeper_active_sessions %d\n", m.ActiveSessions.Load())
}

// RegisterObservability mounts /healthz, /readyz, and /metrics on mux,
// restricting access to direct peers inside allowlist (ignoring X-Forwarded-For).
func RegisterObservability(mux *http.ServeMux, allowlist []netip.Prefix, ready func() bool, m *Metrics) {
	if len(allowlist) == 0 {
		allowlist, _ = ParseAllowlist(nil)
	}
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if !peerAllowed(r.RemoteAddr, allowlist) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("/healthz", guard(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	}))
	mux.HandleFunc("/readyz", guard(func(w http.ResponseWriter, _ *http.Request) {
		if ready != nil && !ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	}))
	mux.HandleFunc("/metrics", guard(func(w http.ResponseWriter, _ *http.Request) {
		m.WritePrometheus(w)
	}))
}
