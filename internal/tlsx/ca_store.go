package tlsx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultCARefreshInterval is the periodic refresh interval for remote CA bundles.
	DefaultCARefreshInterval = 6 * time.Hour
	// DefaultCAFetchTimeout bounds every outbound CA bundle fetch.
	DefaultCAFetchTimeout = 15 * time.Second
	maxCABundleBytes      = 2 << 20 // 2 MiB
)

// CAStore holds a dynamically refreshed *x509.CertPool built from static PEM
// files and/or remote HTTPS URLs. On refresh error, the last known-good pool
// is preserved.
type CAStore struct {
	files      []string
	urls       []string
	httpClient *http.Client
	allowHTTP  bool

	mu   sync.RWMutex
	pool *x509.CertPool
}

// NewCAStore creates a CAStore. When httpClient is nil, a TLS 1.3 client with
// a 15s timeout is used and only https:// URLs are permitted.
func NewCAStore(files, urls []string, httpClient *http.Client) (*CAStore, error) {
	if len(files) == 0 && len(urls) == 0 {
		return nil, errors.New("at least one client CA file or URL is required")
	}
	allowHTTP := httpClient != nil
	if httpClient == nil {
		for _, u := range urls {
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
				return nil, fmt.Errorf("client CA URL %q must use https://", u)
			}
		}
		httpClient = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: NewClientConfig(nil),
			},
			CheckRedirect: CheckHTTPSRedirect,
			Timeout:       DefaultCAFetchTimeout,
		}
	}
	return &CAStore{
		files:      append([]string(nil), files...),
		urls:       append([]string(nil), urls...),
		httpClient: httpClient,
		allowHTTP:  allowHTTP,
	}, nil
}

// Pool returns the active *x509.CertPool.
func (s *CAStore) Pool() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pool
}

// Refresh reloads all configured files and URLs and atomically swaps the active
// pool if at least one valid certificate was loaded. On failure, the previous
// known-good pool is preserved.
func (s *CAStore) Refresh(ctx context.Context) error {
	next := x509.NewCertPool()
	loaded := 0

	for _, f := range s.files {
		data, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read CA file %q: %w", f, err)
		}
		if !next.AppendCertsFromPEM(data) {
			return fmt.Errorf("no valid PEM certificates in %q", f)
		}
		loaded++
	}
	for _, rawURL := range s.urls {
		if !s.allowHTTP && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawURL)), "https://") {
			return fmt.Errorf("client CA URL %q must use https://", rawURL)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return fmt.Errorf("build request for %q: %w", rawURL, err)
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("fetch CA URL %q: %w", rawURL, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxCABundleBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read CA URL %q: %w", rawURL, readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("CA URL %q returned status %d", rawURL, resp.StatusCode)
		}
		if !next.AppendCertsFromPEM(body) {
			return fmt.Errorf("no valid PEM certificates from CA URL %q", rawURL)
		}
		loaded++
	}
	if loaded == 0 {
		return errors.New("no CA certificates loaded")
	}

	s.mu.Lock()
	s.pool = next
	s.mu.Unlock()
	return nil
}

// StartRefreshLoop periodically refreshes the CA pool until ctx is canceled.
func (s *CAStore) StartRefreshLoop(ctx context.Context, interval time.Duration, onErr func(error)) {
	if interval <= 0 {
		interval = DefaultCARefreshInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := s.Refresh(ctx); err != nil && onErr != nil {
					onErr(err)
				}
			}
		}
	}()
}

// GetConfigForClient clones base and attaches the latest CA pool as ClientCAs.
// It fails closed if no CA pool has been loaded yet.
func (s *CAStore) GetConfigForClient(base *tls.Config) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(*tls.ClientHelloInfo) (*tls.Config, error) {
		pool := s.Pool()
		if pool == nil {
			return nil, errors.New("client CA pool not loaded")
		}
		cloned := base.Clone()
		cloned.ClientCAs = pool
		return cloned, nil
	}
}
