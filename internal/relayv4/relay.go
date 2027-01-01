package relayv4

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	DefaultDialTimeout   = 10 * time.Second
	DefaultMaxSessionAge = 16 * time.Hour
)

var (
	ErrMaxSessions      = errors.New("maximum concurrent relay sessions reached")
	ErrSessionNotFound  = errors.New("relay session not found")
	ErrSessionForbidden = errors.New("relay session belongs to another identity")
)

// Manager enforces max_sessions, max_session_age, reconnect grace window, and
// outbound dial timeouts for /v4/connect and /v4/reconnect WebSocket sessions.
type Manager struct {
	MaxSessions    int
	MaxSessionAge  time.Duration
	DialTimeout    time.Duration
	ReconnectGrace time.Duration

	mu       sync.Mutex
	sessions map[string]*Session
}

// NewManager constructs a Manager with safe default timeouts.
func NewManager(maxSessions int, maxAge, dialTimeout time.Duration) *Manager {
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}
	if maxAge <= 0 {
		maxAge = DefaultMaxSessionAge
	}
	return &Manager{
		MaxSessions:   maxSessions,
		MaxSessionAge: maxAge,
		DialTimeout:   dialTimeout,
		sessions:      make(map[string]*Session),
	}
}

// ActiveCount returns the number of currently tracked sessions.
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// SessionTarget returns the SSH target host and port for an active session ID.
func (m *Manager) SessionTarget(sid string) (string, int, bool) {
	m.mu.Lock()
	sess, ok := m.sessions[sid]
	m.mu.Unlock()
	if !ok || sess.closed.Load() {
		return "", 0, false
	}
	host, port := sess.Target()
	return host, port, true
}

// ServeConnect upgrades an authorized HTTP request to a corp-relay-v4
// WebSocket, dials target host:port with a bounded timeout, and pumps data.
func (m *Manager) ServeConnect(w http.ResponseWriter, r *http.Request, host string, port int, checkOrigin func(*http.Request) bool) error {
	return m.ServeConnectOwned(w, r, "", host, port, checkOrigin)
}

// ServeConnectOwned is ServeConnect bound to an owning authenticated identity
// so subsequent /v4/reconnect calls can verify ownership.
func (m *Manager) ServeConnectOwned(w http.ResponseWriter, r *http.Request, owner, host string, port int, checkOrigin func(*http.Request) bool) error {
	if host == "" || port < 1 || port > 65535 {
		http.Error(w, "invalid target host or port", http.StatusBadRequest)
		return errors.New("invalid target host or port")
	}

	m.mu.Lock()
	if m.MaxSessions > 0 && len(m.sessions) >= m.MaxSessions {
		m.mu.Unlock()
		http.Error(w, "too many sessions", http.StatusServiceUnavailable)
		return ErrMaxSessions
	}
	m.mu.Unlock()

	// Upgrade and verify Origin BEFORE dialing target SSH so cross-site
	// requests cannot trigger outbound TCP connections.
	upgrader := websocket.Upgrader{
		HandshakeTimeout: m.DialTimeout,
		Subprotocols:     []string{"ssh"},
		CheckOrigin:      checkOrigin,
	}
	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return fmt.Errorf("websocket upgrade: %w", err)
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: m.DialTimeout}
	sshConn, err := dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		_ = wsConn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseInternalServerErr, "upstream SSH connection failed"),
			time.Now().Add(wsWriteTimeout),
		)
		_ = wsConn.Close()
		return fmt.Errorf("dial %q: %w", target, err)
	}

	sess, err := NewSession(sshConn, RoleServer)
	if err != nil {
		_ = wsConn.Close()
		_ = sshConn.Close()
		return err
	}
	sess.owner = owner
	sess.targetHost = host
	sess.targetPort = port

	m.mu.Lock()
	if m.MaxSessions > 0 && len(m.sessions) >= m.MaxSessions {
		m.mu.Unlock()
		_ = wsConn.Close()
		_ = sess.Close()
		return ErrMaxSessions
	}
	m.sessions[sess.SID()] = sess
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.sessions, sess.SID())
		m.mu.Unlock()
		_ = sess.Close()
	}()

	ctx, cancel := context.WithTimeout(r.Context(), m.MaxSessionAge)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
		case <-sess.Done():
		}
	}()

	return sess.RunManaged(wsConn, m.ReconnectGrace)
}

// ServeReconnect upgrades a /v4/reconnect request and reattaches it to an
// active session owned by owner, replaying unacked bytes starting at clientAck.
func (m *Manager) ServeReconnect(w http.ResponseWriter, r *http.Request, owner, sid string, clientAck uint64, checkOrigin func(*http.Request) bool) error {
	if sid == "" {
		http.Error(w, "missing sid", http.StatusBadRequest)
		return errors.New("missing sid")
	}

	m.mu.Lock()
	sess, ok := m.sessions[sid]
	m.mu.Unlock()
	if !ok || sess.closed.Load() {
		http.Error(w, "session not found", http.StatusNotFound)
		return ErrSessionNotFound
	}
	if sess.owner != owner {
		http.Error(w, "forbidden", http.StatusForbidden)
		return ErrSessionForbidden
	}

	upgrader := websocket.Upgrader{
		HandshakeTimeout: m.DialTimeout,
		Subprotocols:     []string{"ssh"},
		CheckOrigin:      checkOrigin,
	}
	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return fmt.Errorf("websocket upgrade: %w", err)
	}
	return sess.AttachAndReplay(wsConn, clientAck)
}

// CloseAll terminates all active sessions (used during graceful shutdown).
func (m *Manager) CloseAll() {
	m.mu.Lock()
	active := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		active = append(active, s)
	}
	m.mu.Unlock()
	for _, s := range active {
		_ = s.Close()
	}
}
