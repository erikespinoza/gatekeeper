package relayv4

import (
	"context"
	"errors"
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
var ErrStopReconnect = errors.New("stop reconnect")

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
		wmu    sync.Mutex
	)

	writeCmd := func(conn *websocket.Conn, cmd Command) error {
		wmu.Lock()
		defer wmu.Unlock()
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

	var curWS struct {
		sync.Mutex
		conn *websocket.Conn
	}
	curWS.conn = ws
	setWS := func(c *websocket.Conn) {
		curWS.Lock()
		curWS.conn = c
		curWS.Unlock()
	}
	getWS := func() *websocket.Conn {
		curWS.Lock()
		c := curWS.conn
		curWS.Unlock()
		return c
	}

	stdinDone := make(chan error, 1)
	go func() {
		buf := make([]byte, MaxArrayLen)
		for {
			n, err := stdio.Read(buf)
			if n > 0 {
				replay.Append(buf[:n])
				if c := getWS(); c != nil {
					_ = writeCmd(c, Data(buf[:n]))
				}
			}
			if err != nil {
				stdinDone <- err
				return
			}
		}
	}()

	pumpWS := func(conn *websocket.Conn) error {
		conn.SetReadLimit(MaxFrameLen)
		_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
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
				missed, ok := replay.SliceFrom(uint64(c))
				if !ok {
					return ErrAckOutOfWindow
				}
				for len(missed) > 0 {
					chunk := missed
					if len(chunk) > MaxArrayLen {
						chunk = missed[:MaxArrayLen]
					}
					if err := writeCmd(conn, Data(chunk)); err != nil {
						return err
					}
					missed = missed[len(chunk):]
				}
			case Data:
				if _, err := stdio.Write(c); err != nil {
					return err
				}
				mu.Lock()
				rCount += uint64(len(c))
				ack := rCount
				mu.Unlock()
				if err := writeCmd(conn, Ack(ack)); err != nil {
					return err
				}
			case Ack:
				mu.Lock()
				if c.Ack() >= wCount {
					wCount = c.Ack()
				}
				mu.Unlock()
			}
		}
	}

	wsErr := pumpWS(ws)
	for {
		select {
		case err := <-stdinDone:
			if c := getWS(); c != nil {
				_ = c.Close()
			}
			return err
		default:
		}

		mu.Lock()
		curSID := sid
		curAck := rCount
		mu.Unlock()
		if curSID == "" {
			return wsErr
		}

		setWS(nil)
		_ = ws.Close()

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
		setWS(ws)
		wsErr = pumpWS(ws)
	}
}
