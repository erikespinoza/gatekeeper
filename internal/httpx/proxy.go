// Package httpx provides trusted reverse-proxy header resolution, security
// headers, and allowlist-protected observability endpoints.
package httpx

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ProxyConfig controls which direct peer CIDRs are trusted to supply
// X-Forwarded-* headers. When empty (standalone default), forwarded headers
// are ignored completely to minimize blast radius.
type ProxyConfig struct {
	trusted []netip.Prefix
}

// NewProxyConfig parses trusted proxy CIDRs. An empty slice produces a
// fail-closed ProxyConfig that never trusts X-Forwarded-* headers.
func NewProxyConfig(cidrs []string) (*ProxyConfig, error) {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid trusted_proxy_cidr %q: %w", raw, err)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return &ProxyConfig{trusted: prefixes}, nil
}

func (p *ProxyConfig) isTrustedIP(addr netip.Addr) bool {
	if p == nil || len(p.trusted) == 0 || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range p.trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func remoteAddrIP(remoteAddr string) (netip.Addr, string) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, host
	}
	return addr.Unmap(), addr.Unmap().String()
}

// IsTrustedProxy reports whether r.RemoteAddr falls inside a trusted CIDR.
func (p *ProxyConfig) IsTrustedProxy(r *http.Request) bool {
	addr, _ := remoteAddrIP(r.RemoteAddr)
	return p.isTrustedIP(addr)
}

// ClientIP resolves the client IP. X-Forwarded-For is honored only when
// r.RemoteAddr is trusted, walking right-to-left skipping trusted hops to
// defeat leftmost-entry spoofing.
func (p *ProxyConfig) ClientIP(r *http.Request) string {
	remoteIP, remoteStr := remoteAddrIP(r.RemoteAddr)
	if !p.isTrustedIP(remoteIP) {
		return remoteStr
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remoteStr
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if candidate == "" {
			return remoteStr
		}
		ip, err := netip.ParseAddr(candidate)
		if err != nil {
			return remoteStr
		}
		ip = ip.Unmap()
		if !p.isTrustedIP(ip) {
			return ip.String()
		}
	}
	return remoteStr
}

// Scheme returns "https" or "http". X-Forwarded-Proto is honored only from
// trusted proxies and only when exactly "http" or "https".
func (p *ProxyConfig) Scheme(r *http.Request) string {
	if p.IsTrustedProxy(r) {
		proto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
		if proto == "https" || proto == "http" {
			return proto
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// Host returns the effective request host. X-Forwarded-Host is honored only
// from trusted proxies and must not contain whitespace or control characters.
func (p *ProxyConfig) Host(r *http.Request) string {
	if p.IsTrustedProxy(r) {
		xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
		if xfh != "" && !hasControlOrSpace(xfh) {
			if idx := strings.IndexByte(xfh, ','); idx >= 0 {
				xfh = strings.TrimSpace(xfh[:idx])
			}
			if xfh != "" {
				return xfh
			}
		}
	}
	return r.Host
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return true
		}
	}
	return false
}
