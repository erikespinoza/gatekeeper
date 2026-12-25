package acme

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge"
)

const http01PathPrefix = "/.well-known/acme-challenge/"

// HTTP01MemoryProvider implements lego's challenge.Provider and http.Handler
// so gatekeeper can serve HTTP-01 tokens on an unprivileged port (:8080)
// without binding privileged port 80.
type HTTP01MemoryProvider struct {
	mu     sync.RWMutex
	tokens map[string]string
}

// NewHTTP01MemoryProvider returns an empty HTTP-01 challenge responder.
func NewHTTP01MemoryProvider() *HTTP01MemoryProvider {
	return &HTTP01MemoryProvider{
		tokens: make(map[string]string),
	}
}

// Present stores the key authorization for token.
func (p *HTTP01MemoryProvider) Present(_, token, keyAuth string) error {
	p.mu.Lock()
	p.tokens[token] = keyAuth
	p.mu.Unlock()
	return nil
}

// CleanUp removes token after validation completes.
func (p *HTTP01MemoryProvider) CleanUp(_, token, _ string) error {
	p.mu.Lock()
	delete(p.tokens, token)
	p.mu.Unlock()
	return nil
}

// ServeHTTP responds only to GET /.well-known/acme-challenge/<token>.
func (p *HTTP01MemoryProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.URL.Path, http01PathPrefix) {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, http01PathPrefix)
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	p.mu.RLock()
	keyAuth, ok := p.tokens[token]
	p.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(keyAuth))
}

// DelayedDNSProvider wraps a lego DNS-01 provider and sleeps for delay after
// Present before returning, giving DNS records time to propagate before the
// ACME server attempts validation.
type DelayedDNSProvider struct {
	inner challenge.Provider
	delay time.Duration
	ctx   context.Context
}

// NewDelayedDNSProvider wraps inner with a cancellable propagation delay.
func NewDelayedDNSProvider(ctx context.Context, inner challenge.Provider, delay time.Duration) *DelayedDNSProvider {
	if ctx == nil {
		ctx = context.Background()
	}
	return &DelayedDNSProvider{
		inner: inner,
		delay: delay,
		ctx:   ctx,
	}
}

// Present creates the DNS TXT record and waits for delay to elapse.
func (d *DelayedDNSProvider) Present(domain, token, keyAuth string) error {
	if err := d.inner.Present(domain, token, keyAuth); err != nil {
		return err
	}
	if d.delay <= 0 {
		return nil
	}
	timer := time.NewTimer(d.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-d.ctx.Done():
		return d.ctx.Err()
	}
}

// CleanUp removes the DNS TXT record.
func (d *DelayedDNSProvider) CleanUp(domain, token, keyAuth string) error {
	return d.inner.CleanUp(domain, token, keyAuth)
}
