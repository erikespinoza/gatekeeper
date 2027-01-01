// Package auth provides in-memory session management, X.509 mTLS validation,
// and standard OIDC Authorization Code + PKCE authentication.
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const (
	// DefaultMTLSMaxTTL prevents long-lived client certs from minting long-lived cookies.
	DefaultMTLSMaxTTL = 16 * time.Hour
	// DefaultOIDCSessionTTL is used only when verify_userinfo_on_connect is false.
	DefaultOIDCSessionTTL = 15 * time.Minute
	// DefaultMaxAuthSessions caps in-memory sessions to bound RAM usage.
	DefaultMaxAuthSessions = 16384
	// SessionCookieName carries the opaque session identifier.
	SessionCookieName = "gatekeeper_session"
)

var (
	// ErrSessionNotFound is returned when a session does not exist or is expired.
	ErrSessionNotFound = errors.New("session not found or expired")
)

// Session represents an authenticated browser (OIDC) or CLI (mTLS) session.
type Session struct {
	ID          string
	Identity    string
	AuthMethod  string // "mtls" or "oidc"
	Email       string
	Groups      []string
	AccessToken string // Retained in-memory only when verify_userinfo_on_connect is true.
	CreatedAt   time.Time
	ExpiresAt   time.Time // Zero means no local TTL cap (validated via userinfo on connect).
}

// SessionStore is a thread-safe in-memory session store.
type SessionStore struct {
	mu          sync.RWMutex
	sessions    map[string]Session
	maxSessions int
	now         func() time.Time
}

// NewSessionStore constructs an initialized SessionStore.
func NewSessionStore() *SessionStore {
	return &SessionStore{
		sessions:    make(map[string]Session),
		maxSessions: DefaultMaxAuthSessions,
		now:         time.Now,
	}
}

// MTLSTTL caps an mTLS session cookie lifetime to min(maxTTL, cert.NotAfter-now).
func MTLSTTL(maxTTL time.Duration, notAfter, now time.Time) time.Duration {
	if maxTTL <= 0 {
		maxTTL = DefaultMTLSMaxTTL
	}
	remaining := notAfter.Sub(now)
	if remaining <= 0 {
		return 0
	}
	if remaining < maxTTL {
		return remaining
	}
	return maxTTL
}

// Create stores a session under a 32-byte CSPRNG opaque ID and returns it.
func (s *SessionStore) Create(sess Session) (Session, error) {
	if sess.Identity == "" {
		return Session{}, errors.New("session identity must be non-empty")
	}
	now := s.now().UTC()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if !sess.ExpiresAt.IsZero() && !sess.ExpiresAt.After(now) {
		return Session{}, errors.New("session expiry must be in the future")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Session{}, err
	}
	sess.ID = base64.RawURLEncoding.EncodeToString(raw[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	max := s.maxSessions
	if max <= 0 {
		max = DefaultMaxAuthSessions
	}
	if len(s.sessions) >= max {
		for id, existing := range s.sessions {
			if !existing.ExpiresAt.IsZero() && !existing.ExpiresAt.After(now) {
				delete(s.sessions, id)
			}
		}
		if len(s.sessions) >= max {
			var oldestID string
			var oldestTime time.Time
			first := true
			for id, existing := range s.sessions {
				if first || existing.CreatedAt.Before(oldestTime) {
					first = false
					oldestID = id
					oldestTime = existing.CreatedAt
				}
			}
			if !first {
				delete(s.sessions, oldestID)
			}
		}
	}
	s.sessions[sess.ID] = sess
	return sess, nil
}

// Get retrieves an active session by ID, deleting it if expired.
func (s *SessionStore) Get(id string) (Session, error) {
	if id == "" {
		return Session{}, ErrSessionNotFound
	}
	now := s.now().UTC()
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return Session{}, ErrSessionNotFound
	}
	if !sess.ExpiresAt.IsZero() && !sess.ExpiresAt.After(now) {
		s.Delete(id)
		return Session{}, ErrSessionNotFound
	}
	return sess, nil
}

// Delete removes a session by ID.
func (s *SessionStore) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

// UpdateExpiry updates ExpiresAt for an existing, non-expired session and
// returns the updated copy. Returns false if the session is missing or expired.
func (s *SessionStore) UpdateExpiry(id string, expiresAt time.Time) (Session, bool) {
	if id == "" {
		return Session{}, false
	}
	now := s.now().UTC()
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return Session{}, false
	}
	if !sess.ExpiresAt.IsZero() && !sess.ExpiresAt.After(now) {
		delete(s.sessions, id)
		return Session{}, false
	}
	sess.ExpiresAt = expiresAt
	s.sessions[id] = sess
	return sess, true
}

// PruneExpired removes all locally expired sessions and returns the count removed.
func (s *SessionStore) PruneExpired() int {
	now := s.now().UTC()
	removed := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.sessions {
		if !sess.ExpiresAt.IsZero() && !sess.ExpiresAt.After(now) {
			delete(s.sessions, id)
			removed++
		}
	}
	return removed
}

// Count returns the number of active stored sessions.
func (s *SessionStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}
