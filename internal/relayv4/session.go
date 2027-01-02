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

// ErrAckOutOfWindow is returned when a reconnect ack is outside the retained
// replay buffer range.
var ErrAckOutOfWindow = errors.New("reconnect ack out of buffer window")

// Session bridges a single corp-relay-v4 WebSocket connection and an SSH stream.
type Session struct {
	sid        string
	owner      string
	targetHost string
	targetPort int
	ssh        io.ReadWriteCloser
	ws         atomic.Pointer[websocket.Conn]
	role       Role
	replay     *replayBuffer
	rCount     uint64
	wCount     uint64
	rmu        sync.Mutex
	wmu        sync.Mutex
	wsGen      atomic.Uint64
	closeOnce  sync.Once
	closed     atomic.Bool
	done       chan struct{}
	detachCh   chan struct{}
}

// NewSession creates a Session with a CSPRNG UUIDv4 SID when role is RoleServer.
func NewSession(ssh io.ReadWriteCloser, role Role) (*Session, error) {
	s := &Session{
		ssh:      ssh,
		role:     role,
		done:     make(chan struct{}),
		detachCh: make(chan struct{}, 1),
	}
	if role == RoleServer {
		sid, err := newUUIDv4()
		if err != nil {
			return nil, err
		}
		s.sid = sid
		s.replay = newReplayBuffer(DefaultReconnectBufferBytes)
	}
	return s, nil
}

// SID returns the session ID.
func (s *Session) SID() string { return s.sid }

// Owner returns the identity that created the session.
func (s *Session) Owner() string { return s.owner }

// Target returns the SSH target host and port for this session.
func (s *Session) Target() (string, int) { return s.targetHost, s.targetPort }

// Done is closed when the session terminates.
func (s *Session) Done() <-chan struct{} { return s.done }

// Close cleanly tears down the SSH stream and WebSocket and signals Done exactly once.
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.wmu.Lock()
		s.closed.Store(true)
		ws := s.ws.Swap(nil)
		s.wmu.Unlock()
		if s.ssh != nil {
			err = s.ssh.Close()
		}
		if ws != nil {
			_ = ws.Close()
		}
		close(s.done)
	})
	return err
}

func (s *Session) detachWS(ws *websocket.Conn, gen uint64) {
	if s.wsGen.Load() != gen {
		_ = ws.Close()
		return
	}
	if s.ws.CompareAndSwap(ws, nil) {
		_ = ws.Close()
		select {
		case s.detachCh <- struct{}{}:
		default:
		}
	}
}

func (s *Session) configureWS(ws *websocket.Conn) {
	ws.SetReadLimit(MaxFrameLen)
	_ = ws.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	})
}

// Run pumps bidirectional corp-relay-v4 frames between ws and ssh until either
// side closes or returns an error.
func (s *Session) Run(ws *websocket.Conn) error {
	s.wmu.Lock()
	if s.closed.Load() {
		s.wmu.Unlock()
		_ = ws.Close()
		return errors.New("session closed before start")
	}
	gen := s.wsGen.Add(1)
	s.ws.Store(ws)
	s.wmu.Unlock()
	s.configureWS(ws)
	defer s.Close()

	go s.runPing(ws, gen)

	errc := make(chan error, 2)
	go s.runWS(ws, gen, errc)
	go s.runSSH(errc)
	return <-errc
}

// RunManaged runs a server session that keeps the SSH stream alive across
// WebSocket disconnects for up to grace (0 disables session retention).
func (s *Session) RunManaged(ws *websocket.Conn, grace time.Duration) error {
	if grace <= 0 {
		return s.Run(ws)
	}
	s.wmu.Lock()
	if s.closed.Load() {
		s.wmu.Unlock()
		_ = ws.Close()
		return errors.New("session closed before start")
	}
	gen := s.wsGen.Add(1)
	s.ws.Store(ws)
	s.wmu.Unlock()
	s.configureWS(ws)
	defer s.Close()

	sshErr := make(chan error, 1)
	go s.runSSHManaged(sshErr)
	go s.runPing(ws, gen)
	go s.runWSManaged(ws, gen)

	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	stopGrace := func() {
		if graceTimer != nil {
			if !graceTimer.Stop() {
				select {
				case <-graceTimer.C:
				default:
				}
			}
			graceTimer = nil
			graceCh = nil
		}
	}
	defer stopGrace()

	for {
		select {
		case err := <-sshErr:
			return err
		case <-s.done:
			return nil
		case <-s.detachCh:
			if s.ws.Load() == nil && graceTimer == nil {
				graceTimer = time.NewTimer(grace)
				graceCh = graceTimer.C
			} else if s.ws.Load() != nil {
				stopGrace()
			}
		case <-graceCh:
			if s.ws.Load() == nil {
				return errors.New("reconnect grace period expired")
			}
			stopGrace()
		}
	}
}

// AttachAndReplay attaches a replacement WebSocket to an active server session,
// emits RECONNECT_SUCCESS(rCount), replays buffered bytes from clientAck, and
// resumes reading from the new WebSocket.
func (s *Session) AttachAndReplay(ws *websocket.Conn, clientAck uint64) error {
	s.wmu.Lock()
	if s.closed.Load() {
		s.wmu.Unlock()
		_ = ws.Close()
		return errors.New("session closed")
	}
	if s.replay == nil {
		s.wmu.Unlock()
		_ = ws.Close()
		return ErrAckOutOfWindow
	}

	missed, ok := s.replay.SliceFrom(clientAck)
	if !ok {
		s.wmu.Unlock()
		_ = ws.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "ack out of buffer window"),
			time.Now().Add(wsWriteTimeout),
		)
		_ = ws.Close()
		return ErrAckOutOfWindow
	}

	gen := s.wsGen.Add(1)
	old := s.ws.Swap(ws)
	if old != nil {
		_ = old.Close()
	}
	s.configureWS(ws)

	s.rmu.Lock()
	rAck := s.rCount
	s.rmu.Unlock()

	if err := s.writeCmdLocked(ws, ReconnectSuccess(rAck)); err != nil {
		s.wmu.Unlock()
		s.detachWS(ws, gen)
		return err
	}
	for len(missed) > 0 {
		chunk := missed
		if len(chunk) > MaxArrayLen {
			chunk = missed[:MaxArrayLen]
		}
		if err := s.writeCmdLocked(ws, Data(chunk)); err != nil {
			s.wmu.Unlock()
			s.detachWS(ws, gen)
			return err
		}
		missed = missed[len(chunk):]
	}
	s.wmu.Unlock()

	// Cancel any pending grace timer by signaling detachCh while ws != nil.
	select {
	case s.detachCh <- struct{}{}:
	default:
	}

	go s.runPing(ws, gen)
	go s.runWSManaged(ws, gen)
	return nil
}

func (s *Session) writeCmd(cmd Command) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	ws := s.ws.Load()
	if ws == nil {
		return errors.New("websocket not attached")
	}
	return s.writeCmdLocked(ws, cmd)
}

func (s *Session) writeCmdForGen(ws *websocket.Conn, gen uint64, cmd Command) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.wsGen.Load() != gen {
		return errors.New("websocket superseded")
	}
	return s.writeCmdLocked(ws, cmd)
}

func (s *Session) writeCmdLocked(ws *websocket.Conn, cmd Command) error {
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

func (s *Session) runPing(ws *websocket.Conn, gen uint64) {
	ticker := time.NewTicker(wsPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if s.wsGen.Load() != gen {
				return
			}
			s.wmu.Lock()
			_ = ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			err := ws.WriteMessage(websocket.PingMessage, nil)
			s.wmu.Unlock()
			if err != nil {
				s.detachWS(ws, gen)
				return
			}
		}
	}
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
			if s.replay != nil {
				s.replay.Append(buf[:n])
			}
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

func (s *Session) runSSHManaged(errc chan<- error) {
	if err := s.writeCmd(ConnectSuccess(s.sid)); err != nil {
		// Client never received SID, so reconnect is impossible; terminate immediately.
		errc <- err
		return
	}
	buf := make([]byte, MaxArrayLen)
	for {
		n, err := s.ssh.Read(buf)
		if n > 0 {
			// Hold wmu across replay.Append and the socket write so
			// AttachAndReplay cannot drop or duplicate bytes across swap.
			s.wmu.Lock()
			s.replay.Append(buf[:n])
			ws := s.ws.Load()
			gen := s.wsGen.Load()
			if ws != nil {
				if werr := s.writeCmdLocked(ws, Data(buf[:n])); werr != nil {
					s.wmu.Unlock()
					s.detachWS(ws, gen)
				} else {
					s.wmu.Unlock()
				}
			} else {
				s.wmu.Unlock()
			}
		}
		if err != nil {
			errc <- err
			return
		}
	}
}

func (s *Session) runWS(ws *websocket.Conn, gen uint64, errc chan<- error) {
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
		if err := s.handleCommand(ws, gen, payload); err != nil {
			errc <- err
			return
		}
		if s.wsGen.Load() != gen {
			return
		}
	}
}

func (s *Session) runWSManaged(ws *websocket.Conn, gen uint64) {
	for {
		msgType, r, err := ws.NextReader()
		if err != nil {
			s.detachWS(ws, gen)
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(wsIdleTimeout))
		if msgType != websocket.BinaryMessage {
			s.detachWS(ws, gen)
			return
		}
		payload, err := io.ReadAll(io.LimitReader(r, MaxFrameLen+1))
		if err != nil || len(payload) > MaxFrameLen {
			s.detachWS(ws, gen)
			return
		}
		if err := s.handleCommand(ws, gen, payload); err != nil {
			s.detachWS(ws, gen)
			return
		}
		if s.wsGen.Load() != gen {
			return
		}
	}
}

func (s *Session) handleCommand(ws *websocket.Conn, gen uint64, raw []byte) error {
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
	case ReconnectSuccess:
		if s.role != RoleClient {
			return fmt.Errorf("%w: unexpected RECONNECT_SUCCESS", ErrBadCommand)
		}
		return nil
	case Data:
		s.rmu.Lock()
		n, err := s.ssh.Write(c)
		s.rCount += uint64(n)
		ack := s.rCount
		s.rmu.Unlock()
		if err != nil {
			return err
		}
		return s.writeCmdForGen(ws, gen, Ack(ack))
	case Ack:
		s.rmu.Lock()
		if c.Ack() < s.wCount {
			prev := s.wCount
			s.rmu.Unlock()
			return fmt.Errorf("reverse ack %d -> %d", prev, c.Ack())
		}
		s.wCount = c.Ack()
		s.rmu.Unlock()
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
