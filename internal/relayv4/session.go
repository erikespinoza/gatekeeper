package relayv4

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// Role indicates whether Session acts as the relay server or CLI client.
type Role int

const (
	RoleServer Role = iota
	RoleClient

	wsWriteTimeout = 15 * time.Second
	wsPingInterval = 30 * time.Second
	wsIdleTimeout  = 90 * time.Second
)

// Session bridges a single corp-relay-v4 WebSocket connection and an SSH stream.
type Session struct {
	sid       string
	ssh       io.ReadWriteCloser
	ws        atomic.Pointer[websocket.Conn]
	role      Role
	rCount    uint64
	wCount    uint64
	wmu       sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool
	done      chan struct{}
}

// NewSession creates a Session with a CSPRNG UUIDv4 SID when role is RoleServer.
func NewSession(ssh io.ReadWriteCloser, role Role) (*Session, error) {
	s := &Session{
		ssh:  ssh,
		role: role,
		done: make(chan struct{}),
	}
	if role == RoleServer {
		sid, err := newUUIDv4()
		if err != nil {
			return nil, err
		}
		s.sid = sid
	}
	return s, nil
}

// SID returns the session ID.
func (s *Session) SID() string { return s.sid }

// Done is closed when the session terminates.
func (s *Session) Done() <-chan struct{} { return s.done }

// Close cleanly tears down the SSH stream and WebSocket and signals Done exactly once.
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.ssh != nil {
			err = s.ssh.Close()
		}
		if ws := s.ws.Load(); ws != nil {
			_ = ws.Close()
		}
		close(s.done)
	})
	return err
}

// Run pumps bidirectional corp-relay-v4 frames between ws and ssh until either
// side closes or returns an error.
func (s *Session) Run(ws *websocket.Conn) error {
	s.ws.Store(ws)
	if s.closed.Load() {
		_ = ws.Close()
		return errors.New("session closed before start")
	}
	ws.SetReadLimit(MaxFrameLen)
	_ = ws.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	})
	defer s.Close()

	go s.runPing(ws)

	errc := make(chan error, 2)
	go s.runWS(ws, errc)
	go s.runSSH(errc)
	return <-errc
}

func (s *Session) runPing(ws *websocket.Conn) {
	ticker := time.NewTicker(wsPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			s.wmu.Lock()
			_ = ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			err := ws.WriteMessage(websocket.PingMessage, nil)
			s.wmu.Unlock()
			if err != nil {
				_ = s.Close()
				return
			}
		}
	}
}

func (s *Session) writeCmd(cmd Command) error {
	ws := s.ws.Load()
	if ws == nil {
		return errors.New("websocket not attached")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	w, err := ws.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return err
	}
	if err := cmd.Write(w); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

func (s *Session) runSSH(errc chan<- error) {
	if s.role == RoleServer {
		if err := s.writeCmd(ConnectSuccess(s.sid)); err != nil {
			errc <- err
			return
		}
	}
	buf := make([]byte, MaxArrayLen)
	for {
		n, err := s.ssh.Read(buf)
		if n > 0 {
			if werr := s.writeCmd(Data(buf[:n])); werr != nil {
				errc <- werr
				return
			}
		}
		if err != nil {
			errc <- err
			return
		}
	}
}

func (s *Session) runWS(ws *websocket.Conn, errc chan<- error) {
	for {
		msgType, r, err := ws.NextReader()
		if err != nil {
			errc <- err
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(wsIdleTimeout))
		if msgType != websocket.BinaryMessage {
			errc <- fmt.Errorf("unsupported websocket message type: %d", msgType)
			return
		}
		payload, err := io.ReadAll(io.LimitReader(r, MaxFrameLen+1))
		if err != nil {
			errc <- err
			return
		}
		if len(payload) > MaxFrameLen {
			errc <- fmt.Errorf("%w: frame exceeds %d bytes", ErrBadLen, MaxFrameLen)
			return
		}
		if err := s.handleCommand(payload); err != nil {
			errc <- err
			return
		}
	}
}

func (s *Session) handleCommand(raw []byte) error {
	cmd, err := Unmarshal(raw)
	if err != nil {
		return err
	}
	switch c := cmd.(type) {
	case ConnectSuccess:
		if s.role != RoleClient || s.sid != "" {
			return fmt.Errorf("%w: unexpected CONNECT_SUCCESS", ErrBadCommand)
		}
		s.sid = c.SID()
		return nil
	case Data:
		s.rCount += uint64(len(c))
		if _, err := s.ssh.Write(c); err != nil {
			return err
		}
		return s.writeCmd(Ack(s.rCount))
	case Ack:
		if c.Ack() < s.wCount {
			return fmt.Errorf("reverse ack %d -> %d", s.wCount, c.Ack())
		}
		s.wCount = c.Ack()
		return nil
	default:
		return errors.New("unsupported relay command")
	}
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
