package relayv4

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	defaultClientReconnectWindow = 60 * time.Second
	maxClientReconnectBackoff    = 5 * time.Second
)

// ErrStopReconnect signals that the client should not retry /v4/reconnect
// (e.g., HTTP 401/403/404 or expired client certificate).
var (
	ErrStopReconnect = errors.New("stop reconnect")
	errStdioWrite    = errors.New("stdio write failed")
)

// ReconnectFunc dials /v4/reconnect?sid=<sid>&ack=<ack> and returns the new
// WebSocket connection. Wrap permanent errors with ErrStopReconnect.
type ReconnectFunc func(ctx context.Context, sid string, ack uint64) (*websocket.Conn, error)

// RunClientWithReconnect pumps stdio <-> corp-relay-v4 WebSocket with
// bounded /v4/reconnect retries on transient WebSocket drops.
func RunClientWithReconnect(
	ctx context.Context,
	stdio io.ReadWriteCloser,
	ws *websocket.Conn,
	reconnect ReconnectFunc,
) error {
	if reconnect == nil {
		sess, err := NewSession(stdio, RoleClient)
		if err != nil {
			return err
		}
		return sess.Run(ws)
	}

	replay := newReplayBuffer(DefaultReconnectBufferBytes)
	var (
		mu     sync.Mutex
		sid    string
		rCount uint64
		wCount uint64

		// wmu serializes curWS transitions, replay buffer Append/SliceFrom, and
		// WebSocket writes so stdin bytes can never be reordered across reconnect.
		wmu   sync.Mutex
		curWS *websocket.Conn = ws
	)

	writeCmdLocked := func(conn *websocket.Conn, cmd Command) error {
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		w, err := conn.NextWriter(websocket.BinaryMessage)
		if err != nil {
			return err
		}
		if err := cmd.Write(w); err != nil {
			_ = w.Close()
			return err
		}
		return w.Close()
	}

	defer func() {
		wmu.Lock()
		c := curWS
		curWS = nil
		wmu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		if ws != nil && ws != c {
			_ = ws.Close()
		}
	}()

	stdinDone := make(chan error, 1)
	go func() {
		buf := make([]byte, MaxArrayLen)
		for {
			n, err := stdio.Read(buf)
			if n > 0 {
				wmu.Lock()
				replay.Append(buf[:n])
				c := curWS
				var werr error
				if c != nil {
					werr = writeCmdLocked(c, Data(buf[:n]))
					if werr != nil {
						curWS = nil
					}
				}
				wmu.Unlock()
				if werr != nil && c != nil {
					_ = c.Close()
				}
			}
			if err != nil {
				wmu.Lock()
				c := curWS
				curWS = nil
				wmu.Unlock()
				if c != nil {
					_ = c.Close()
				}
				stdinDone <- err
				return
			}
		}
	}()

	pumpWS := func(conn *websocket.Conn) error {
		conn.SetReadLimit(MaxFrameLen)
		_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
		conn.SetPingHandler(func(appData string) error {
			_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
			return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(wsWriteTimeout))
		})
		conn.SetPongHandler(func(string) error {
			return conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
		})
		for {
			msgType, r, err := conn.NextReader()
			if err != nil {
				return err
			}
			_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
			if msgType != websocket.BinaryMessage {
				return errors.New("unsupported websocket message type")
			}
			payload, err := io.ReadAll(io.LimitReader(r, MaxFrameLen+1))
			if err != nil || len(payload) > MaxFrameLen {
				return ErrBadLen
			}
			cmd, err := Unmarshal(payload)
			if err != nil {
				return err
			}
			switch c := cmd.(type) {
			case ConnectSuccess:
				mu.Lock()
				sid = c.SID()
				mu.Unlock()
			case ReconnectSuccess:
				wmu.Lock()
				missed, ok := replay.SliceFrom(uint64(c))
				if !ok {
					wmu.Unlock()
					return ErrAckOutOfWindow
				}
				for len(missed) > 0 {
					chunk := missed
					if len(chunk) > MaxArrayLen {
						chunk = missed[:MaxArrayLen]
					}
					if err := writeCmdLocked(conn, Data(chunk)); err != nil {
						wmu.Unlock()
						return err
					}
					missed = missed[len(chunk):]
				}
				// Publish the reconnected socket only after replay completes.
				curWS = conn
				wmu.Unlock()
			case Data:
				if _, err := stdio.Write(c); err != nil {
					return fmt.Errorf("%w: %v", errStdioWrite, err)
				}
				mu.Lock()
				rCount += uint64(len(c))
				ack := rCount
				mu.Unlock()
				wmu.Lock()
				err := writeCmdLocked(conn, Ack(ack))
				wmu.Unlock()
				if err != nil {
					return err
				}
			case Ack:
				mu.Lock()
				if c.Ack() < wCount {
					prev := wCount
					mu.Unlock()
					return fmt.Errorf("reverse ack %d -> %d", prev, c.Ack())
				}
				wCount = c.Ack()
				mu.Unlock()
			}
		}
	}

	wsErr := pumpWS(ws)
	for {
		select {
		case err := <-stdinDone:
			return err
		default:
		}
		if errors.Is(wsErr, ErrAckOutOfWindow) || errors.Is(wsErr, errStdioWrite) {
			return wsErr
		}

		mu.Lock()
		curSID := sid
		curAck := rCount
		mu.Unlock()
		if curSID == "" {
			return wsErr
		}

		// Close ws before acquiring wmu so any stuck writeCmdLocked unblocks immediately.
		_ = ws.Close()
		wmu.Lock()
		curWS = nil
		wmu.Unlock()

		deadline := time.Now().Add(defaultClientReconnectWindow)
		backoff := time.Second
		var reconnected *websocket.Conn
		for time.Now().Before(deadline) {
			select {
			case err := <-stdinDone:
				return err
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			conn, err := reconnect(ctx, curSID, curAck)
			if err == nil {
				reconnected = conn
				break
			}
			if errors.Is(err, ErrStopReconnect) {
				return err
			}
			backoff *= 2
			if backoff > maxClientReconnectBackoff {
				backoff = maxClientReconnectBackoff
			}
		}
		if reconnected == nil {
			return wsErr
		}
		ws = reconnected
		wsErr = pumpWS(ws)
	}
}
